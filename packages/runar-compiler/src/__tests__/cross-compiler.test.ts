import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { execSync } from 'child_process';
import { writeFileSync, mkdtempSync, rmSync, readdirSync, readFileSync, existsSync, statSync } from 'fs';
import { join, dirname, resolve } from 'path';
import { fileURLToPath } from 'url';
import { tmpdir } from 'os';
import { compile as compileSource, compileFromANF, lowerToANF } from '../index.js';
import { parse } from '../passes/01-parse.js';
import type { ANFProgram } from '../ir/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// This file iterates conformance/example fixtures and tier binaries to
// generate its `it()` cases, the same shape that let
// `rust-parser-examples.test.ts` go vacuously green (see its own comment):
// a per-fixture test body that returns early on a missing path executes
// zero `expect()` calls and still reports PASSED. `expect.hasAssertions()`
// makes a future reintroduction of that pattern fail loudly instead. See
// `multi-format.test.ts`'s copy of this guard for a permanent regression
// test proving the mechanism (F-391).
beforeEach(() => {
  expect.hasAssertions();
});

// ---------------------------------------------------------------------------
// CI vs. local behavior switch.
//
// Locally, missing toolchains warn-and-skip so devs can iterate without
// every compiler installed. In CI, missing toolchains are a hard failure —
// silent skips at the suite level were hiding real CI-runner-setup gaps.
// Pattern matches conformance/runner/runner.ts::assertAllCompilersAvailableInCi.
// ---------------------------------------------------------------------------
const IS_CI = process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true';

const MISSING_COMPILERS_IN_CI: { name: string; hint: string; detail?: string }[] = [];

function reportMissingCompiler(name: string, installHint: string, detail?: string): void {
  if (IS_CI) {
    MISSING_COMPILERS_IN_CI.push({ name, hint: installHint, detail });
    const detailLine = detail ? `\n  detail: ${detail.trim().split('\n').slice(0, 5).join('\n          ')}` : '';
    console.error(`FATAL: ${name} compiler not found in CI environment — fix runner setup. (install: ${installHint})${detailLine}`);
  } else {
    console.warn(`WARNING: ${name.toUpperCase()}_NOT_INSTALLED — install via ${installHint} to enable ${name} cross-compiler tests`);
  }
}

// ---------------------------------------------------------------------------
// Check if Go is available
// ---------------------------------------------------------------------------

let hasGo = false;
try {
  execSync('go version', { stdio: 'pipe' });
  hasGo = true;
} catch {
  // Go not available
}

// ---------------------------------------------------------------------------
// Staleness check helpers
// ---------------------------------------------------------------------------

/**
 * Walk a directory tree (recursively) and return the most recent mtime in ms
 * across every regular file whose name matches one of `includeExts` (matched
 * as suffixes) or one of `includeNames` (matched exactly). Returns 0 if the
 * root does not exist or is unreadable so callers treat that as "no source
 * newer than the binary," never triggering a spurious rebuild.
 *
 * Implementation uses `readdirSync({withFileTypes: true})` so the total cost
 * is one stat per matching file plus one readdir per directory.
 */
function newestMtimeMs(root: string, includeExts: string[], includeNames: string[]): number {
  if (!existsSync(root)) return 0;
  let max = 0;
  const stack: string[] = [root];
  while (stack.length > 0) {
    const dir = stack.pop()!;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        // Skip target/ to avoid walking gigabytes of build artifacts.
        if (entry.name === 'target' || entry.name === 'node_modules') continue;
        stack.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const matched =
        includeNames.includes(entry.name) ||
        includeExts.some((ext) => entry.name.endsWith(ext));
      if (!matched) continue;
      try {
        const m = statSync(full).mtimeMs;
        if (m > max) max = m;
      } catch {
        // ignore unreadable files
      }
    }
  }
  return max;
}

/**
 * Returns true if `binaryPath` does not exist OR if any source file under
 * `sourceRoot` matching `includeExts`/`includeNames` is newer than the
 * binary's mtime.
 */
function isBinaryStale(
  binaryPath: string,
  sourceRoot: string,
  includeExts: string[],
  includeNames: string[] = [],
): boolean {
  if (!existsSync(binaryPath)) return true;
  let binMtime = 0;
  try {
    binMtime = statSync(binaryPath).mtimeMs;
  } catch {
    return true;
  }
  const newestSrc = newestMtimeMs(sourceRoot, includeExts, includeNames);
  return newestSrc > binMtime;
}

// ---------------------------------------------------------------------------
// Check if Rust (cargo) is available and the compiler is built
// ---------------------------------------------------------------------------

let hasRust = false;
let rustBinaryPath: string | null = null;

try {
  execSync('cargo --version', { stdio: 'pipe' });
  hasRust = true;
} catch {
  // Rust/cargo not available
}

let rustBuildStderr = '';
if (hasRust) {
  const rustCompilerDir = join(__dirname, '..', '..', '..', '..', 'compilers', 'rust');
  const candidatePath = join(rustCompilerDir, 'target', 'release', 'runar-compiler-rust');
  // Rebuild the release binary when it is missing, or when any Rust source
  // file or Cargo manifest is newer than the existing binary. The previous
  // logic skipped the build whenever any binary existed, which caused 33
  // false test failures during the feat/fixed-arrays merge when a stale
  // release binary was reused after upstream Rust source updates.
  const stale = isBinaryStale(
    candidatePath,
    rustCompilerDir,
    ['.rs'],
    ['Cargo.toml', 'Cargo.lock'],
  );
  if (!stale) {
    rustBinaryPath = candidatePath;
  } else {
    try {
      execSync('cargo build --release', {
        cwd: rustCompilerDir,
        timeout: 600000,
        stdio: 'pipe',
      });
      if (existsSync(candidatePath)) {
        rustBinaryPath = candidatePath;
      }
    } catch (err) {
      // Build failed; Rust tests will be skipped (or hard-fail in CI below).
      rustBuildStderr = (err as { stderr?: Buffer })?.stderr?.toString?.() ?? String(err);
    }
  }
}

// ---------------------------------------------------------------------------
// Visibility warnings for skipped compilers (or FATAL in CI — see IS_CI block at end of probes)
// ---------------------------------------------------------------------------

if (!hasGo) reportMissingCompiler('go', 'https://go.dev/dl/');
if (!hasRust || !rustBinaryPath) {
  reportMissingCompiler(
    'rust',
    'https://rustup.rs',
    !hasRust ? 'cargo --version not found on PATH' : `cargo build --release failed:\n${rustBuildStderr}`,
  );
}

// ---------------------------------------------------------------------------
// Python: invoke via `python3 -m runar_compiler` with cwd=compilers/python
// ---------------------------------------------------------------------------
const PYTHON_COMPILER_DIR = join(__dirname, '..', '..', '..', '..', 'compilers', 'python');
let hasPython = false;
try {
  execSync('python3 --version', { stdio: 'pipe' });
  execSync('python3 -c "import runar_compiler"', {
    cwd: PYTHON_COMPILER_DIR,
    stdio: 'pipe',
  });
  hasPython = true;
} catch {
  // python3 or runar_compiler not importable
}

// ---------------------------------------------------------------------------
// Zig: invoke the pre-built compiler binary at zig-out/bin/runar-zig.
// ---------------------------------------------------------------------------
const ZIG_BINARY_CANDIDATE = join(
  __dirname, '..', '..', '..', '..', 'compilers', 'zig', 'zig-out', 'bin', 'runar-zig',
);
const zigBinaryPath: string | null = existsSync(ZIG_BINARY_CANDIDATE)
  ? ZIG_BINARY_CANDIDATE
  : null;

// ---------------------------------------------------------------------------
// Ruby: invoke via `ruby compilers/ruby/bin/runar-compiler-ruby`.
// ---------------------------------------------------------------------------
const RUBY_SCRIPT_CANDIDATE = join(
  __dirname, '..', '..', '..', '..', 'compilers', 'ruby', 'bin', 'runar-compiler-ruby',
);
let rubyScriptPath: string | null = null;
try {
  execSync('ruby --version', { stdio: 'pipe' });
  if (existsSync(RUBY_SCRIPT_CANDIDATE)) rubyScriptPath = RUBY_SCRIPT_CANDIDATE;
} catch {
  // ruby not installed
}

// ---------------------------------------------------------------------------
// Java: invoke `java -jar compilers/java/build/libs/runar-java*.jar`.
// Mirrors the binary-discovery pattern from conformance/runner/runner.ts
// (findJavaBinary). If the jar is missing we attempt to build it via the gradle wrapper
// once; if the wrapper is unavailable or the build fails we skip with a warning.
// ---------------------------------------------------------------------------
const JAVA_COMPILER_DIR = join(__dirname, '..', '..', '..', '..', 'compilers', 'java');

function findJavaJar(): string | null {
  const libsDir = join(JAVA_COMPILER_DIR, 'build', 'libs');
  const candidates: string[] = [];
  const preferred = join(libsDir, 'runar-java.jar');
  if (existsSync(preferred)) candidates.push(preferred);
  if (existsSync(libsDir)) {
    try {
      for (const entry of readdirSync(libsDir)) {
        if (entry.startsWith('runar-java-compiler-') && entry.endsWith('.jar')) {
          candidates.push(join(libsDir, entry));
        }
      }
    } catch {
      // ignore
    }
  }
  return candidates.length > 0 ? candidates[0]! : null;
}

let javaJarPath: string | null = null;
let javaProbeFailure = '';
try {
  execSync('java -version', { stdio: 'pipe' });
  javaJarPath = findJavaJar();
  if (!javaJarPath) {
    // Attempt a one-shot gradle build. Capture stderr so CI can surface
    // it instead of silently swallowing setup failures.
    try {
      // F-0382: the pinned wrapper (Gradle 8.5), never whatever `gradle` is
      // on PATH. CI builds the jar in a setup step (`./gradlew jar`) before this
      // suite runs, so this fallback only fires for a local run without it.
      execSync('./gradlew --version', { cwd: JAVA_COMPILER_DIR, stdio: 'pipe' });
      execSync('./gradlew jar --no-daemon', {
        cwd: JAVA_COMPILER_DIR,
        timeout: 600_000,
        stdio: 'pipe',
      });
      javaJarPath = findJavaJar();
    } catch (err) {
      const e = err as { stderr?: Buffer; stdout?: Buffer };
      javaProbeFailure = (e?.stderr?.toString?.() ?? '') + (e?.stdout?.toString?.() ?? '') || String(err);
    }
  }
} catch (err) {
  javaProbeFailure = `java -version failed: ${(err as Error).message}`;
}

if (!hasPython) reportMissingCompiler('python', 'https://www.python.org/downloads/ + pip install -e compilers/python');
if (!zigBinaryPath) reportMissingCompiler('zig', 'https://ziglang.org/download/ + cd compilers/zig && zig build');
if (!rubyScriptPath) reportMissingCompiler('ruby', 'https://www.ruby-lang.org/en/downloads/ (script lives at compilers/ruby/bin/runar-compiler-ruby)');
if (!javaJarPath) {
  reportMissingCompiler(
    'java',
    'https://adoptium.net + then `cd compilers/java && ./gradlew jar`',
    javaProbeFailure || undefined,
  );
}

// CI gate is OPT-IN. Most CI jobs are language-specific and intentionally
// install only the toolchain they need (e.g. the TypeScript Compiler job
// does not install Zig). Hard-failing on every CI run would block those.
//
// Set RUNAR_REQUIRE_ALL_COMPILERS=1 on jobs whose contract IS "all 7
// toolchains present" (e.g. the dedicated cross-compiler matrix job, if
// added) to upgrade the FATAL log lines above to a hard suite failure.
// Without that env var, missing toolchains still log FATAL and the per-suite
// describe.skipIf blocks and per-tier it.skipIf cases below skip them — the
// FATAL is grep-able for runner-setup audits but does not abort collection.
// No comparison may drop a missing tier inside a case that still passes
// (GK-GAP-011; pinned by gk-gap-011-no-silent-tier-skip.test.ts).
if (
  IS_CI &&
  MISSING_COMPILERS_IN_CI.length > 0 &&
  process.env.RUNAR_REQUIRE_ALL_COMPILERS === '1'
) {
  const list = MISSING_COMPILERS_IN_CI.map((m) => m.name).join(', ');
  throw new Error(
    `Cross-compiler test suite cannot run with RUNAR_REQUIRE_ALL_COMPILERS=1 ` +
    `unless every toolchain is installed. Missing: ${list}. ` +
    `See FATAL lines above for per-compiler diagnostics.`,
  );
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

function tsCompileErrors(sourceName: string, diagnostics: { severity?: string; message?: string }[]): string {
  const errors = diagnostics
    .filter((d) => d.severity === 'error')
    .map((d) => d.message)
    .filter((m): m is string => typeof m === 'string' && m.length > 0);

  if (errors.length === 0) {
    return `Compilation of ${sourceName} failed with no error diagnostics.`;
  }

  return `Compilation of ${sourceName} failed:\n${errors.map((e) => `  ${e}`).join('\n')}`;
}

// Path to the Go compiler source
const GO_COMPILER_DIR = join(__dirname, '..', '..', '..', '..', 'compilers', 'go');

// Path to the Rust compiler source
const RUST_COMPILER_DIR = join(__dirname, '..', '..', '..', '..', 'compilers', 'rust');

// Path to the conformance tests directory
const CONFORMANCE_DIR = join(__dirname, '..', '..', '..', '..', 'conformance', 'tests');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Serialize an ANF program to JSON, handling bigint values.
 */
function anfToJson(anf: ANFProgram): string {
  return JSON.stringify(anf, (_key, value) => {
    if (typeof value === 'bigint') {
      // The Go IR parser expects plain numbers for small values
      if (value >= Number.MIN_SAFE_INTEGER && value <= Number.MAX_SAFE_INTEGER) {
        return Number(value);
      }
      // Oversize bigints get the canonical JS BigInt suffix `n` so the Go
      // IR decoder can distinguish them from hex-encoded ByteString
      // literals (which never carry a trailing `n`). Matches the IR
      // encoding the TS reference compiler ships in compiled artifacts.
      return value.toString() + 'n';
    }
    return value;
  }, 2);
}

interface CompilerOutput {
  hex: string | null;
  stderr: string;
}

/**
 * Run the Go compiler on an ANF IR JSON file, returning the hex output and stderr.
 */
function runGoCompiler(irFilePath: string): CompilerOutput {
  try {
    const result = execSync(
      // --disable-constant-folding mirrors the TS-side option used to
      // generate the IR; without this Go re-applies folding to the
      // already-folded ANF and produces bytes inconsistent with TS.
      `go run . --ir "${irFilePath}" --hex --disable-constant-folding`,
      {
        cwd: GO_COMPILER_DIR,
        timeout: 30000,
        stdio: ['pipe', 'pipe', 'pipe'],
        maxBuffer: 16 * 1024 * 1024,
      },
    );
    return { hex: result.toString().trim(), stderr: '' };
  } catch (e: unknown) {
    const stderr = (e as { stderr?: Buffer })?.stderr?.toString().trim() ?? '';
    return { hex: null, stderr };
  }
}

/**
 * Run the Rust compiler on an ANF IR JSON file, returning the hex output and stderr.
 * Uses the pre-built release binary for speed.
 */
function runRustCompiler(irFilePath: string): CompilerOutput {
  if (!rustBinaryPath) return { hex: null, stderr: 'Rust binary not available' };
  try {
    const result = execSync(
      `"${rustBinaryPath}" --ir "${irFilePath}" --hex --disable-constant-folding`,
      {
        cwd: RUST_COMPILER_DIR,
        timeout: 30000,
        stdio: ['pipe', 'pipe', 'pipe'],
        maxBuffer: 16 * 1024 * 1024,
      },
    );
    return { hex: result.toString().trim(), stderr: '' };
  } catch (e: unknown) {
    const stderr = (e as { stderr?: Buffer })?.stderr?.toString().trim() ?? '';
    return { hex: null, stderr };
  }
}

/**
 * Run the Python compiler on an ANF IR JSON file.
 *
 * The Python package is located at compilers/python/runar_compiler — we
 * invoke it as a module from that cwd so `import runar_compiler` resolves
 * without requiring the user to `pip install -e .` first.
 */
function runPythonCompiler(irFilePath: string): CompilerOutput {
  try {
    const result = execSync(
      `python3 -m runar_compiler --ir "${irFilePath}" --hex --disable-constant-folding`,
      {
        cwd: PYTHON_COMPILER_DIR,
        timeout: 60_000,
        stdio: ['pipe', 'pipe', 'pipe'],
        maxBuffer: 16 * 1024 * 1024,
      },
    );
    return { hex: result.toString().trim(), stderr: '' };
  } catch (e: unknown) {
    const stderr = (e as { stderr?: Buffer })?.stderr?.toString().trim() ?? '';
    return { hex: null, stderr };
  }
}

/**
 * Run the Zig compiler on an ANF IR JSON file using the `compile-ir`
 * subcommand. Zig's debug allocator prints leak warnings on stderr for
 * the current build; we rely on stdout for the canonical output.
 */
function runZigCompiler(irFilePath: string): CompilerOutput {
  if (!zigBinaryPath) return { hex: null, stderr: 'Zig binary not available' };
  try {
    // Zig's `compile-ir` rejects --disable-constant-folding because the
    // IR path doesn't run the folder; passing the flag is an error.
    const result = execSync(
      `"${zigBinaryPath}" compile-ir "${irFilePath}" --hex`,
      {
        timeout: 30_000,
        stdio: ['pipe', 'pipe', 'pipe'],
        maxBuffer: 16 * 1024 * 1024,
      },
    );
    return { hex: result.toString().trim(), stderr: '' };
  } catch (e: unknown) {
    const stderr = (e as { stderr?: Buffer })?.stderr?.toString().trim() ?? '';
    return { hex: null, stderr };
  }
}

/**
 * Run the Ruby compiler on an ANF IR JSON file.
 */
function runRubyCompiler(irFilePath: string): CompilerOutput {
  if (!rubyScriptPath) return { hex: null, stderr: 'Ruby compiler not available' };
  try {
    const result = execSync(
      `ruby "${rubyScriptPath}" --ir "${irFilePath}" --hex --disable-constant-folding`,
      {
        timeout: 60_000,
        stdio: ['pipe', 'pipe', 'pipe'],
        maxBuffer: 16 * 1024 * 1024,
      },
    );
    return { hex: result.toString().trim(), stderr: '' };
  } catch (e: unknown) {
    const stderr = (e as { stderr?: Buffer })?.stderr?.toString().trim() ?? '';
    return { hex: null, stderr };
  }
}

/**
 * Run the Java compiler on an ANF IR JSON file. JVM startup is the dominant
 * cost (~600ms cold) so timeouts are bumped to 60s to absorb it.
 */
function runJavaCompiler(irFilePath: string): CompilerOutput {
  if (!javaJarPath) return { hex: null, stderr: 'Java compiler jar not available' };
  try {
    const result = execSync(
      `java -jar "${javaJarPath}" --ir "${irFilePath}" --hex --disable-constant-folding`,
      {
        timeout: 60_000,
        stdio: ['pipe', 'pipe', 'pipe'],
        maxBuffer: 16 * 1024 * 1024,
      },
    );
    return { hex: result.toString().trim(), stderr: '' };
  } catch (e: unknown) {
    const stderr = (e as { stderr?: Buffer })?.stderr?.toString().trim() ?? '';
    return { hex: null, stderr };
  }
}

/**
 * Assert that a cross-compiler produced output, throwing with context on failure.
 */
function requireHex(output: CompilerOutput, compiler: string, contractName: string): string {
  if (output.hex === null) {
    throw new Error(
      `${compiler} compiler produced no output for ${contractName}${output.stderr ? `:\n${output.stderr}` : ''}`,
    );
  }
  if (output.hex.length === 0) {
    throw new Error(`${compiler} compiler produced empty hex for ${contractName}`);
  }
  return output.hex;
}

// ---------------------------------------------------------------------------
// Contract sources (without imports, matching the e2e test convention)
// ---------------------------------------------------------------------------

/**
 * Contract sources WITHOUT import statements -- the parser recognizes
 * SmartContract, assert, PubKey, Sig etc. as built-in names from context.
 *
 * These match the convention used in the existing e2e.test.ts.
 */
const P2PKH_SOURCE = `
class P2PKH extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  public unlock(sig: Sig) {
    assert(checkSig(sig, this.pk));
  }
}
`;

const HASHLOCK_SOURCE = `
class HashLock extends SmartContract {
  readonly hashValue: Sha256;

  constructor(hashValue: Sha256) {
    super(hashValue);
    this.hashValue = hashValue;
  }

  public unlock(preimage: ByteString) {
    assert(sha256(preimage) === this.hashValue);
  }
}
`;

const ESCROW_SOURCE = `
class Escrow extends SmartContract {
  readonly buyer: PubKey;
  readonly seller: PubKey;
  readonly arbiter: PubKey;

  constructor(buyer: PubKey, seller: PubKey, arbiter: PubKey) {
    super(buyer, seller, arbiter);
    this.buyer = buyer;
    this.seller = seller;
    this.arbiter = arbiter;
  }

  public release(sig: Sig) {
    assert(checkSig(sig, this.buyer));
  }

  public refund(sig: Sig) {
    assert(checkSig(sig, this.seller));
  }
}
`;

const MULTISIG_SOURCE = `
class MultiSig2of3 extends SmartContract {
  readonly pk1: PubKey;
  readonly pk2: PubKey;
  readonly pk3: PubKey;

  constructor(pk1: PubKey, pk2: PubKey, pk3: PubKey) {
    super(pk1, pk2, pk3);
    this.pk1 = pk1;
    this.pk2 = pk2;
    this.pk3 = pk3;
  }

  public unlock(sig1: Sig, sig2: Sig) {
    assert(checkMultiSig([sig1, sig2], [this.pk1, this.pk2, this.pk3]));
  }
}
`;

/**
 * Stateful contracts whose single mutable property is a variable-length
 * (push-data-framed) state type.
 *
 * `Sig` and `SigHashPreimage` are stored exactly like `ByteString` — all seven
 * SDKs' `encodeStateValue` enumerate the fixed-size types and push-data-frame
 * everything else — but three separate type lists in the stack-lowering pass
 * disagreed, each in a different subset of tiers:
 *
 *   * the state WRITER (`add_output` / `compute_state_bytes`) framed only the
 *     literal `ByteString`, so the continuation a mutating method built could
 *     not be decoded by the next spend's reader — present in 6 tiers, Zig
 *     alone was right;
 *   * `computeUsesCodePart`'s var-length property set likewise, so a terminal
 *     read of the field fell back to the deploy-time constructor placeholder —
 *     present in 6 tiers, Rust alone was right (fixed by bc6cf19a / R-015);
 *   * the TS reader's size table had no case at all and threw.
 *
 * Because every tier consumes the SAME ANF IR here, these four contracts pin
 * the seven backends against each other on both faces of the bug: `*Write`
 * exercises the writer, `*Read` the `_codePart` / deserialize path.
 */
const SIG_STATE_WRITE_SOURCE = `
class SigStateWrite extends StatefulSmartContract {
  tag: Sig;

  constructor(tag: Sig) {
    super(tag);
    this.tag = tag;
  }

  public update(next: Sig) {
    this.tag = next;
  }
}
`;

const SIG_STATE_READ_SOURCE = `
class SigStateRead extends StatefulSmartContract {
  tag: Sig;

  constructor(tag: Sig) {
    super(tag);
    this.tag = tag;
  }

  public check(expected: bigint) {
    assert(len(this.tag) === expected);
  }
}
`;

const PREIMAGE_STATE_WRITE_SOURCE = `
class PreimageStateWrite extends StatefulSmartContract {
  tag: SigHashPreimage;

  constructor(tag: SigHashPreimage) {
    super(tag);
    this.tag = tag;
  }

  // Rewritten from itself: a public SigHashPreimage parameter must reach
  // checkPreimage() on every path (GK-GAP-010).
  public update() {
    this.tag = this.tag;
  }
}
`;

const PREIMAGE_STATE_READ_SOURCE = `
class PreimageStateRead extends StatefulSmartContract {
  tag: SigHashPreimage;

  constructor(tag: SigHashPreimage) {
    super(tag);
    this.tag = tag;
  }

  public check(expected: bigint) {
    assert(len(this.tag) === expected);
  }
}
`;

/**
 * Stateful contracts whose single mutable property is a FIXED-width curve
 * point — the mirror image of the `Sig` cases above.
 *
 * `P256Point` (64 bytes) and `P384Point` (96 bytes) are `ByteString` subtypes
 * with a hard, compile-time-known width, exactly like `Point` (64). All seven
 * backends serialize them raw, un-framed — `P256Point` lowers byte-identically
 * to `Point` — and the TS-tier assertions plus the measured digests live in
 * `curve-point-state-width.test.ts`.
 *
 * Nothing in the repo (no example, no conformance fixture) declares a
 * curve-point state property, so these four contracts are the only thing
 * holding the seven tiers together on this width. Without them a tier could
 * silently start push-data-framing either type — the exact drift that made
 * `Sig` a fund-loss bug in six tiers.
 */
const P256_STATE_WRITE_SOURCE = `
class P256StateWrite extends StatefulSmartContract {
  tag: P256Point;

  constructor(tag: P256Point) {
    super(tag);
    this.tag = tag;
  }

  public update(next: P256Point) {
    this.tag = next;
  }
}
`;

const P256_STATE_READ_SOURCE = `
class P256StateRead extends StatefulSmartContract {
  tag: P256Point;

  constructor(tag: P256Point) {
    super(tag);
    this.tag = tag;
  }

  public check(expected: bigint) {
    assert(len(this.tag) === expected);
  }
}
`;

const P384_STATE_WRITE_SOURCE = `
class P384StateWrite extends StatefulSmartContract {
  tag: P384Point;

  constructor(tag: P384Point) {
    super(tag);
    this.tag = tag;
  }

  public update(next: P384Point) {
    this.tag = next;
  }
}
`;

const P384_STATE_READ_SOURCE = `
class P384StateRead extends StatefulSmartContract {
  tag: P384Point;

  constructor(tag: P384Point) {
    super(tag);
    this.tag = tag;
  }

  public check(expected: bigint) {
    assert(len(this.tag) === expected);
  }
}
`;

/**
 * D9 refuses a SigHashPreimage property on the source path and D15 on the IR
 * path (`--ir` / compileFromANF), so the two Preimage* contracts compile
 * nowhere any more. They are lowered below the validator and every tier's IR
 * loader is held to refusing them with the D9 text (see the D15 block at the
 * end of this file); the Sig* rows keep the shared var-length state framing
 * under test.
 */
const IR_ONLY_SOURCES = new Set([PREIMAGE_STATE_WRITE_SOURCE, PREIMAGE_STATE_READ_SOURCE]);
const compile = compileSource;
const D9_PREIMAGE_STATE =
  "property 'tag' cannot hold a SigHashPreimage: a preimage stored in a property was fixed before the " +
  'spending transaction existed, so it can never pass checkPreimage() and every field an extractor ' +
  'reads from it is unverified';

const CONTRACT_SOURCES: { name: string; source: string }[] = [
  { name: 'P2PKH', source: P2PKH_SOURCE },
  { name: 'HashLock', source: HASHLOCK_SOURCE },
  { name: 'Escrow', source: ESCROW_SOURCE },
  { name: 'MultiSig2of3', source: MULTISIG_SOURCE },
  { name: 'SigStateWrite', source: SIG_STATE_WRITE_SOURCE },
  { name: 'SigStateRead', source: SIG_STATE_READ_SOURCE },
  { name: 'P256StateWrite', source: P256_STATE_WRITE_SOURCE },
  { name: 'P256StateRead', source: P256_STATE_READ_SOURCE },
  { name: 'P384StateWrite', source: P384_STATE_WRITE_SOURCE },
  { name: 'P384StateRead', source: P384_STATE_READ_SOURCE },
];


// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe.skipIf(!hasGo)('Cross-compiler: TS IR -> Go Script', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  for (const { name, source } of CONTRACT_SOURCES) {
    it(`TS compiler produces ANF IR for ${name}`, () => {
      const result = compile(source);
      if (!result.success) {
        const errors = result.diagnostics.filter(d => d.severity === 'error');
        throw new Error(`Compilation of ${name} failed:\n` + errors.map(e => `  ${e.message}`).join('\n'));
      }
      expect(result.anf).not.toBeNull();
      expect(result.anf!.contractName).toBe(name);
      expect(result.anf!.methods.length).toBeGreaterThan(0);
    });

    it(`Go compiler accepts ${name} ANF IR and produces hex matching TS`, () => {
      const tsResult = compile(source);
      if (!tsResult.success) {
        throw new Error(tsCompileErrors(name, tsResult.diagnostics));
      }

      expect(tsResult.anf).not.toBeNull();
      expect(typeof tsResult.scriptHex).toBe('string');
      const tsAnf = tsResult.anf!;
      const tsHex = tsResult.scriptHex as string;

      const irJson = anfToJson(tsAnf);
      const irPath = join(tempDir, `${name}.anf.json`);
      writeFileSync(irPath, irJson);

      const goHex = requireHex(runGoCompiler(irPath), 'Go', name);

      // The Go compiler must produce output matching the TS reference byte-for-byte
      expect(goHex.toLowerCase()).toBe(tsHex.toLowerCase());
    });
  }

  it('both TS and Go compilers accept the same P2PKH ANF IR and produce identical hex', () => {
    const result = compile(P2PKH_SOURCE);
    expect(result.success).toBe(true);
    expect(result.anf).not.toBeNull();

    // TS compiler produced ANF IR successfully
    const tsAnf = result.anf!;
    expect(tsAnf.contractName).toBe('P2PKH');

    // Write ANF IR for Go
    expect(typeof result.scriptHex).toBe('string');
    const tsHex = result.scriptHex as string;

    const irJson = anfToJson(tsAnf);
    const irPath = join(tempDir, 'p2pkh-both.anf.json');
    writeFileSync(irPath, irJson);

    const goHex = requireHex(runGoCompiler(irPath), 'Go', 'P2PKH');

    // Go must produce hex output matching the TS reference byte-for-byte
    expect(goHex.toLowerCase()).toBe(tsHex.toLowerCase());
  });
});

// ---------------------------------------------------------------------------
// Cross-compiler: TS IR -> Rust Script
// ---------------------------------------------------------------------------

describe.skipIf(!hasRust || !rustBinaryPath)('Cross-compiler: TS IR -> Rust Script', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-rust-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  for (const { name, source } of CONTRACT_SOURCES) {
    it(`Rust compiler accepts ${name} ANF IR and produces hex matching TS`, () => {
      const tsResult = compile(source);
      if (!tsResult.success) {
        throw new Error(tsCompileErrors(name, tsResult.diagnostics));
      }

      expect(tsResult.anf).not.toBeNull();
      expect(typeof tsResult.scriptHex).toBe('string');
      const tsAnf = tsResult.anf!;
      const tsHex = tsResult.scriptHex as string;

      const irJson = anfToJson(tsAnf);
      const irPath = join(tempDir, `${name}.anf.json`);
      writeFileSync(irPath, irJson);

      const rustHex = requireHex(runRustCompiler(irPath), 'Rust', name);

      // The Rust compiler must produce output matching the TS reference byte-for-byte
      expect(rustHex.toLowerCase()).toBe(tsHex.toLowerCase());
    });
  }

  it('both TS and Rust compilers accept the same P2PKH ANF IR and produce identical hex', () => {
    const result = compile(P2PKH_SOURCE);
    expect(result.success).toBe(true);
    expect(result.anf).not.toBeNull();

    const tsAnf = result.anf!;
    expect(tsAnf.contractName).toBe('P2PKH');

    expect(typeof result.scriptHex).toBe('string');
    const tsHex = result.scriptHex as string;

    const irJson = anfToJson(tsAnf);
    const irPath = join(tempDir, 'p2pkh-both-rust.anf.json');
    writeFileSync(irPath, irJson);

    const rustHex = requireHex(runRustCompiler(irPath), 'Rust', 'P2PKH');
    expect(rustHex.toLowerCase()).toBe(tsHex.toLowerCase());
  });
});

// ---------------------------------------------------------------------------
// Test compilation of all example contracts through TS + Go pipeline
// ---------------------------------------------------------------------------

// Examples that currently compile on the TS tier ONLY, keyed by example
// directory name with a required justification (mirrors ZIG_PORT_PENDING in
// zig-parser-examples.test.ts — tracked explicitly, never silently dropped).
const TS_ONLY_EXAMPLES = new Map<string, string>([
  // The TS stack lowerer keeps outer-scope refs (method params / pre-loop
  // consts) alive across unrolled loops (fix in 05-stack-lower.ts); the Go
  // and Rust lowerers still reject such programs with "value 'inCount' not
  // found on stack". CompanionVerifier's bounded multi-input walk depends
  // on that fix. Remove this entry when the loop-scope fix is ported to
  // the other tiers.
  ['companion-verifier', 'Go/Rust stack lowering lacks the outer-scope-refs-across-unrolled-loops fix'],
]);

function findExampleContracts(targetTier?: string): { name: string; source: string }[] {
  const examplesDir = join(__dirname, '..', '..', '..', '..', 'examples', 'ts');
  const contracts: { name: string; source: string }[] = [];

  // Build a lookup of conformance fixture name → allowed tiers, so that
  // examples whose conformance fixture explicitly opts a tier out are
  // also skipped here (e.g. schnorr-zkp is ts/go/python-only by BUG-001).
  const fixtureAllowlists = new Map<string, string[]>();
  try {
    const dirs = readdirSync(CONFORMANCE_DIR, { withFileTypes: true });
    for (const dir of dirs) {
      if (!dir.isDirectory()) continue;
      const configFile = join(CONFORMANCE_DIR, dir.name, 'source.json');
      if (!existsSync(configFile)) continue;
      try {
        const config = JSON.parse(readFileSync(configFile, 'utf-8')) as {
          compilers?: string[];
        };
        if (config.compilers) {
          fixtureAllowlists.set(dir.name, config.compilers);
        }
      } catch {
        // ignore malformed source.json — surfaced by other tests
      }
    }
  } catch {
    // conformance dir missing — leave map empty
  }

  try {
    const dirs = readdirSync(examplesDir, { withFileTypes: true });
    for (const dir of dirs) {
      if (!dir.isDirectory()) continue;
      const dirPath = join(examplesDir, dir.name);
      const files = readdirSync(dirPath);
      for (const file of files) {
        if (file.endsWith('.runar.ts')) {
          // examples/ts/{name}/ contracts map 1:1 to conformance fixtures of
          // the same name (by directory). Skip if the fixture's allowlist
          // excludes the target tier.
          if (targetTier) {
            const allowlist = fixtureAllowlists.get(dir.name);
            if (allowlist && !allowlist.includes(targetTier)) continue;
            // TS-only examples without a conformance fixture (see
            // TS_ONLY_EXAMPLES above for the tracked justifications).
            if (targetTier !== 'ts' && TS_ONLY_EXAMPLES.has(dir.name)) continue;
          }
          const source = readFileSync(join(dirPath, file), 'utf-8');
          contracts.push({ name: file.replace('.runar.ts', ''), source });
        }
      }
    }
  } catch {
    // examples directory may not exist
  }

  return contracts;
}

describe.skipIf(!hasGo)('Cross-compiler: all examples TS IR -> Go', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-examples-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  const examples = findExampleContracts('go');

  for (const example of examples) {
    it(`compiles ${example.name} through TS -> Go pipeline`, () => {
      // Compile through TS compiler
      const result = compile(example.source);

      if (!result.success) {
        throw new Error(tsCompileErrors(example.name, result.diagnostics));
      }

      expect(result.anf).not.toBeNull();
      expect(typeof result.scriptHex).toBe('string');
      const exampleAnf = result.anf!;
      const tsHex = result.scriptHex as string;

      // Write ANF IR to temp file
      const irJson = anfToJson(exampleAnf);
      const irPath = join(tempDir, `${example.name}.anf.json`);
      writeFileSync(irPath, irJson);

      // Run Go compiler
      const goHex = requireHex(runGoCompiler(irPath), 'Go', example.name);
      expect(goHex.toLowerCase()).toBe(tsHex.toLowerCase());
    });
  }
});

// ---------------------------------------------------------------------------
// Conformance golden file tests: Go output must match expected-script.hex
// ---------------------------------------------------------------------------

function findConformanceTests(targetTier?: string): { name: string; sourceFile: string; hexFile: string }[] {
  const tests: { name: string; sourceFile: string; hexFile: string }[] = [];

  // Input-format priority when a fixture only ships non-TS sources. The TS
  // compiler dispatches by file extension, so any of these work end-to-end.
  const EXT_PRIORITY = [
    '.runar.ts', '.runar.sol', '.runar.move', '.runar.py',
    '.runar.rb', '.runar.rs', '.runar.go', '.runar.zig',
  ];

  try {
    const dirs = readdirSync(CONFORMANCE_DIR, { withFileTypes: true });
    for (const dir of dirs) {
      if (!dir.isDirectory()) continue;
      const dirPath = join(CONFORMANCE_DIR, dir.name);
      const hexFile = join(dirPath, 'expected-script.hex');
      if (!existsSync(hexFile)) continue;

      // Find a source file: prefer .runar.ts where available, fall back to
      // any other supported source format so go-only / sol-only fixtures are
      // still exercised through the TS compiler's multi-format parser.
      let sourceFile: string | undefined;
      let fixtureAllowlist: string[] | undefined;
      const configFile = join(dirPath, 'source.json');
      if (existsSync(configFile)) {
        const config = JSON.parse(readFileSync(configFile, 'utf-8')) as {
          path?: string;
          sources?: Record<string, string>;
          compilers?: string[];
        };
        fixtureAllowlist = config.compilers;
        if (config.sources) {
          for (const ext of EXT_PRIORITY) {
            if (config.sources[ext]) {
              sourceFile = resolve(dirPath, config.sources[ext]!);
              break;
            }
          }
        }
        if (!sourceFile && config.path) {
          sourceFile = resolve(dirPath, config.path);
        }
      }
      if (!sourceFile) {
        const files = readdirSync(dirPath);
        for (const ext of EXT_PRIORITY) {
          const runarFile = files.find(f => f.endsWith(ext));
          if (runarFile) { sourceFile = join(dirPath, runarFile); break; }
        }
      }
      if (!sourceFile) continue;

      // Honour the per-fixture compiler allowlist (e.g. Go-only crypto
      // fixtures, BUG-001 schnorr-zkp which is scoped to ts/go/python
      // because the other tiers truncate 256-bit literals).
      if (targetTier && fixtureAllowlist && !fixtureAllowlist.includes(targetTier)) {
        continue;
      }

      tests.push({
        name: dir.name,
        sourceFile,
        hexFile,
      });
    }
  } catch {
    // conformance directory may not exist
  }

  return tests;
}

describe.skipIf(!hasGo)('Cross-compiler conformance: Go output vs golden hex', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-conformance-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  // N-314 (R144): this case compiles the source with the TS frontend first,
  // so a fixture whose allowlist excludes ts AND which TS has no codegen for
  // (today the Go-only BN254 pairing) cannot run here. Skipped BY NAME, only
  // when also allowlisted away from ts; the skipped set is pinned below so a
  // new one fails loudly. Its Go golden is gated by the conformance runner and
  // executed by conformance/witnesses/real-crypto/bn254-pairing.json.
  const EXPECTED_NOT_TS_COMPILABLE = ['bn254-pairing'];
  const excludesTs = (name: string): boolean => {
    const sj = join(CONFORMANCE_DIR, name, 'source.json');
    if (!existsSync(sj)) return false;
    const cfg = JSON.parse(readFileSync(sj, 'utf-8')) as { compilers?: string[] };
    return Array.isArray(cfg.compilers) && !cfg.compilers.includes('ts');
  };
  const allGoTests = findConformanceTests('go');
  const skippedNotTs = allGoTests
    .filter(t => excludesTs(t.name) && EXPECTED_NOT_TS_COMPILABLE.includes(t.name))
    .map(t => t.name)
    .sort();
  const conformanceTests = allGoTests.filter(t => !skippedNotTs.includes(t.name));

  it('skips exactly the expected fixtures whose allowlist excludes ts (N-314)', () => {
    expect(skippedNotTs).toEqual(EXPECTED_NOT_TS_COMPILABLE);
  });

  for (const test of conformanceTests) {
    it(`${test.name}: Go hex output matches expected-script.hex`, () => {
      const source = readFileSync(test.sourceFile, 'utf-8');
      const expectedHex = readFileSync(test.hexFile, 'utf-8').trim();

      // Compile through TS compiler (disable constant folding to match golden files).
      // fileName is passed so the parser dispatches to the correct frontend
      // for non-TS source fixtures (.runar.go, .runar.sol, etc.).
      const result = compile(source, {
        disableConstantFolding: true,
        fileName: test.sourceFile,
      });
      if (!result.success) {
        throw new Error(tsCompileErrors(test.name, result.diagnostics));
      }

      expect(result.anf).not.toBeNull();
      const conformanceAnf = result.anf!;

      // Write ANF IR to temp file
      const irJson = anfToJson(conformanceAnf);
      const irPath = join(tempDir, `${test.name}.anf.json`);
      writeFileSync(irPath, irJson);

      // Run Go compiler
      const goHex = requireHex(runGoCompiler(irPath), 'Go', test.name);

      // Byte-for-byte comparison against the golden hex file
      expect(goHex.toLowerCase()).toBe(expectedHex.toLowerCase());
    });
  }
});

// ---------------------------------------------------------------------------
// Cross-compiler: all examples TS IR -> Rust
// ---------------------------------------------------------------------------

describe.skipIf(!hasRust || !rustBinaryPath)('Cross-compiler: all examples TS IR -> Rust', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-examples-rust-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  const examples = findExampleContracts('rust');

  for (const example of examples) {
    it(`compiles ${example.name} through TS -> Rust pipeline`, () => {
      const result = compile(example.source);

      if (!result.success) {
        throw new Error(tsCompileErrors(example.name, result.diagnostics));
      }

      expect(result.anf).not.toBeNull();
      expect(typeof result.scriptHex).toBe('string');
      const exampleAnf = result.anf!;
      const tsHex = result.scriptHex as string;

      const irJson = anfToJson(exampleAnf);
      const irPath = join(tempDir, `${example.name}.anf.json`);
      writeFileSync(irPath, irJson);

      const rustHex = requireHex(runRustCompiler(irPath), 'Rust', example.name);
      expect(rustHex.toLowerCase()).toBe(tsHex.toLowerCase());
    });
  }
});

// ---------------------------------------------------------------------------
// Conformance golden file tests: Rust output must match expected-script.hex
// ---------------------------------------------------------------------------

describe.skipIf(!hasRust || !rustBinaryPath)('Cross-compiler conformance: Rust output vs golden hex', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-conformance-rust-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  const conformanceTests = findConformanceTests('rust');

  for (const test of conformanceTests) {
    it(`${test.name}: Rust hex output matches expected-script.hex`, () => {
      const source = readFileSync(test.sourceFile, 'utf-8');
      const expectedHex = readFileSync(test.hexFile, 'utf-8').trim();

      // Disable constant folding to match golden files.
      // fileName is passed so the parser dispatches to the correct frontend
      // for non-TS source fixtures (.runar.go, .runar.sol, etc.).
      const result = compile(source, {
        disableConstantFolding: true,
        fileName: test.sourceFile,
      });
      if (!result.success) {
        throw new Error(tsCompileErrors(test.name, result.diagnostics));
      }

      expect(result.anf).not.toBeNull();
      const conformanceAnf = result.anf!;

      const irJson = anfToJson(conformanceAnf);
      const irPath = join(tempDir, `${test.name}.anf.json`);
      writeFileSync(irPath, irJson);

      const rustHex = requireHex(runRustCompiler(irPath), 'Rust', test.name);
      expect(rustHex.toLowerCase()).toBe(expectedHex.toLowerCase());
    });
  }
});

// ---------------------------------------------------------------------------
// Cross-compiler: all three compilers produce identical hex
// ---------------------------------------------------------------------------

describe.skipIf(!hasGo || !hasRust || !rustBinaryPath)('Cross-compiler: all three compilers produce identical hex', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-all-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  it('TS, Go, and Rust all produce identical hex for P2PKH', () => {
    const result = compile(P2PKH_SOURCE);
    expect(result.success).toBe(true);
    expect(result.anf).not.toBeNull();
    expect(typeof result.scriptHex).toBe('string');

    const tsAnf = result.anf!;
    const tsHex = (result.scriptHex as string).toLowerCase();

    const irJson = anfToJson(tsAnf);
    const irPath = join(tempDir, 'p2pkh-all-three.anf.json');
    writeFileSync(irPath, irJson);

    // Run Go compiler
    const goHex = requireHex(runGoCompiler(irPath), 'Go', 'P2PKH');

    // Run Rust compiler
    const rustHex = requireHex(runRustCompiler(irPath), 'Rust', 'P2PKH');

    // All three must match
    expect(goHex.toLowerCase()).toBe(tsHex);
    expect(rustHex.toLowerCase()).toBe(tsHex);
    expect(goHex.toLowerCase()).toBe(rustHex.toLowerCase());
  });
});

// ---------------------------------------------------------------------------
// Cross-compiler: TS IR -> Python Script
// ---------------------------------------------------------------------------

describe.skipIf(!hasPython)('Cross-compiler: TS IR -> Python Script', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-python-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  for (const { name, source } of CONTRACT_SOURCES) {
    // Python startup is slow compared to Go/Rust; lift the per-test
    // timeout to 60s to absorb the interpreter cold-start.
    it(`Python compiler accepts ${name} ANF IR and produces hex matching TS`, () => {
      const tsResult = compile(source);
      if (!tsResult.success) {
        throw new Error(tsCompileErrors(name, tsResult.diagnostics));
      }

      expect(tsResult.anf).not.toBeNull();
      expect(typeof tsResult.scriptHex).toBe('string');
      const tsAnf = tsResult.anf!;
      const tsHex = tsResult.scriptHex as string;

      const irJson = anfToJson(tsAnf);
      const irPath = join(tempDir, `${name}.anf.json`);
      writeFileSync(irPath, irJson);

      const pyHex = requireHex(runPythonCompiler(irPath), 'Python', name);
      expect(pyHex.toLowerCase()).toBe(tsHex.toLowerCase());
    }, 60_000);
  }
});

// ---------------------------------------------------------------------------
// Cross-compiler: TS IR -> Zig Script
// ---------------------------------------------------------------------------

describe.skipIf(!zigBinaryPath)('Cross-compiler: TS IR -> Zig Script', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-zig-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  for (const { name, source } of CONTRACT_SOURCES) {
    it(`Zig compiler accepts ${name} ANF IR and produces hex matching TS`, () => {
      const tsResult = compile(source);
      if (!tsResult.success) {
        throw new Error(tsCompileErrors(name, tsResult.diagnostics));
      }

      expect(tsResult.anf).not.toBeNull();
      expect(typeof tsResult.scriptHex).toBe('string');
      const tsAnf = tsResult.anf!;
      const tsHex = tsResult.scriptHex as string;

      const irJson = anfToJson(tsAnf);
      const irPath = join(tempDir, `${name}.anf.json`);
      writeFileSync(irPath, irJson);

      const zigHex = requireHex(runZigCompiler(irPath), 'Zig', name);
      expect(zigHex.toLowerCase()).toBe(tsHex.toLowerCase());
    }, 60_000);
  }
});

// ---------------------------------------------------------------------------
// Cross-compiler: TS IR -> Ruby Script
// ---------------------------------------------------------------------------

describe.skipIf(!rubyScriptPath)('Cross-compiler: TS IR -> Ruby Script', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-ruby-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  for (const { name, source } of CONTRACT_SOURCES) {
    // Ruby interpreter + gem load is slow; 60s per test.
    it(`Ruby compiler accepts ${name} ANF IR and produces hex matching TS`, () => {
      const tsResult = compile(source);
      if (!tsResult.success) {
        throw new Error(tsCompileErrors(name, tsResult.diagnostics));
      }

      expect(tsResult.anf).not.toBeNull();
      expect(typeof tsResult.scriptHex).toBe('string');
      const tsAnf = tsResult.anf!;
      const tsHex = tsResult.scriptHex as string;

      const irJson = anfToJson(tsAnf);
      const irPath = join(tempDir, `${name}.anf.json`);
      writeFileSync(irPath, irJson);

      const rubyHex = requireHex(runRubyCompiler(irPath), 'Ruby', name);
      expect(rubyHex.toLowerCase()).toBe(tsHex.toLowerCase());
    }, 60_000);
  }
});

// ---------------------------------------------------------------------------
// Cross-compiler: TS IR -> Java Script
// ---------------------------------------------------------------------------

describe.skipIf(!javaJarPath)('Cross-compiler: TS IR -> Java Script', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-java-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  for (const { name, source } of CONTRACT_SOURCES) {
    // JVM startup is slow; 60s per test mirrors the Ruby/Python pattern.
    it(`Java compiler accepts ${name} ANF IR and produces hex matching TS`, () => {
      const tsResult = compile(source);
      if (!tsResult.success) {
        throw new Error(tsCompileErrors(name, tsResult.diagnostics));
      }

      expect(tsResult.anf).not.toBeNull();
      expect(typeof tsResult.scriptHex).toBe('string');
      const tsAnf = tsResult.anf!;
      const tsHex = tsResult.scriptHex as string;

      const irJson = anfToJson(tsAnf);
      const irPath = join(tempDir, `${name}.anf.json`);
      writeFileSync(irPath, irJson);

      const javaHex = requireHex(runJavaCompiler(irPath), 'Java', name);
      expect(javaHex.toLowerCase()).toBe(tsHex.toLowerCase());
    }, 60_000);
  }
});

// ---------------------------------------------------------------------------
// Mutable `RabinSig` / `RabinPubKey` state width — all seven tiers
// ---------------------------------------------------------------------------
//
// `RabinSig` / `RabinPubKey` are `bigint` ALIASES: a mutable one is stored in
// the state section as a bare 8-byte OP_NUM2BIN word. Every tier's READER says
// so (`isNumericStateType` and its peers, the deserialize size table, the fixed
// state-section length). Go, Rust, Python, Ruby and Java's state SERIALIZERS
// did NOT — they tested the literal `bigint` — so those five wrote a MINIMAL
// script-number encoding into a section their own script reads as fixed 8.
//
// For any value whose minimal encoding is not exactly 8 bytes the continuation
// is unreadable by the next spend: deploy succeeds, the first spend succeeds,
// and the UTXO that spend creates is dead. `31276a06` widened writer and reader
// in TS; `e06f8c2c` widened only Go's reader, and four tiers followed Go.
//
// These cases lower the SAME TS-produced ANF through all seven backends, so a
// divergence can only be the stack-lowering serializer. Every tier's own
// `bigint` output is the reference, because that is the path whose writer and
// reader are known to agree.
// ---------------------------------------------------------------------------

/** Mutating method, implicit continuation — the compute-state-bytes writer. */
function rabinWriteSource(propType: string): string {
  return `import { StatefulSmartContract } from 'runar-lang';
class RabinStateWrite extends StatefulSmartContract {
  tag: ${propType};
  constructor(tag: ${propType}) { super(tag); this.tag = tag; }
  public update(next: ${propType}): void { this.tag = next; }
}
`;
}

/** Mutating method with an EXPLICIT addOutput — the add-output writer. */
function rabinAddOutputSource(propType: string): string {
  return `import { StatefulSmartContract } from 'runar-lang';
class RabinStateAddOutput extends StatefulSmartContract {
  tag: ${propType};
  constructor(tag: ${propType}) { super(tag); this.tag = tag; }
  public update(next: ${propType}): void { this.tag = next; this.addOutput(1000n, next); }
}
`;
}

const RABIN_STATE_SHAPES = [
  { label: 'implicit continuation', build: rabinWriteSource, file: 'RabinStateWrite' },
  { label: 'explicit addOutput', build: rabinAddOutputSource, file: 'RabinStateAddOutput' },
] as const;

const RABIN_STATE_TIERS: { name: string; skip: boolean; run: (ir: string) => CompilerOutput }[] = [
  { name: 'Go', skip: !hasGo, run: runGoCompiler },
  { name: 'Rust', skip: !rustBinaryPath, run: runRustCompiler },
  { name: 'Python', skip: !hasPython, run: runPythonCompiler },
  { name: 'Zig', skip: !zigBinaryPath, run: runZigCompiler },
  { name: 'Ruby', skip: !rubyScriptPath, run: runRubyCompiler },
  { name: 'Java', skip: !javaJarPath, run: runJavaCompiler },
];

describe('Cross-compiler: mutable Rabin state is a fixed 8-byte word in all 7 tiers', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-rabin-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  /** Lower `source` to ANF with TS, write the IR, and return {irPath, tsHex}. Memoised by name. */
  const lowered = new Map<string, { irPath: string; tsHex: string }>();
  function lowerToIr(source: string, name: string): { irPath: string; tsHex: string } {
    const hit = lowered.get(name);
    if (hit) return hit;
    const tsResult = compile(source);
    if (!tsResult.success) {
      throw new Error(tsCompileErrors(name, tsResult.diagnostics));
    }
    const irPath = join(tempDir, `${name}.anf.json`);
    writeFileSync(irPath, anfToJson(tsResult.anf!));
    const out = { irPath, tsHex: (tsResult.scriptHex as string).toLowerCase() };
    lowered.set(name, out);
    return out;
  }

  // GK-GAP-011: one case per tier, so an absent tier reports SKIPPED instead
  // of being dropped inside a case that still reports PASSED.
  for (const { label, build, file } of RABIN_STATE_SHAPES) {
    for (const propType of ['RabinSig', 'RabinPubKey'] as const) {
      const controlName = `${file}-bigint`;
      const rabinName = `${file}-${propType}`;

      it(`${label}: a mutable ${propType} field lowers to the bigint bytes in TS (reference)`, () => {
        const control = lowerToIr(build('bigint'), controlName);
        const rabin = lowerToIr(build(propType), rabinName);
        // TS is the reference. Its writer and reader were widened together in
        // 31276a06, so its Rabin bytes ARE its bigint bytes.
        expect(rabin.tsHex).toBe(control.tsHex);
      });

      for (const tier of RABIN_STATE_TIERS) {
        it.skipIf(tier.skip)(`${label}: a mutable ${propType} field lowers to the bigint bytes in ${tier.name}`, () => {
          const control = lowerToIr(build('bigint'), controlName);
          const rabin = lowerToIr(build(propType), rabinName);
          const controlHex = requireHex(tier.run(control.irPath), tier.name, controlName)
            .toLowerCase();
          const rabinHex = requireHex(tier.run(rabin.irPath), tier.name, rabinName)
            .toLowerCase();

          // Each tier against its OWN bigint output: a tier whose serializer
          // still tests the literal `bigint` fails here even if every tier
          // fails together.
          expect(
            rabinHex,
            `${tier.name}: a mutable ${propType} field is not serialized as the fixed ` +
              `8-byte word its own reader splits (writer/reader split)`,
          ).toBe(controlHex);

          // And against TS, so the seven stay byte-identical.
          expect(rabinHex, `${tier.name} diverges from the TS reference`).toBe(rabin.tsHex);
        }, 180_000);
      }
    }
  }
});

// ---------------------------------------------------------------------------
// Terminal read of a fixed-size field with a variable-length SIBLING — 7 tiers
// ---------------------------------------------------------------------------
//
// R-074. `lowerDeserializeState` picks its extraction strategy from a
// CONTRACT-level fact — "does ANY mutable property carry a push-data length
// prefix". When one does, the state section can only be located through the
// `_codePart`-relative offset, so the whole deserialization is gated on
// `_codePart` being on the stack; without it the pass drops the state section
// and every `loadProp` resolves to the DEPLOY-TIME constructor placeholder
// baked into the locking script.
//
// `computeUsesCodePart`, which decides whether `_codePart` is provisioned,
// asked a strictly narrower METHOD-level question: "does THIS method read a
// variable-length property". A terminal method reading only the `bigint`
// sibling answered no, and read a value frozen at deploy time forever.
//
// All seven tiers agreed on the broken script, which is exactly why no parity
// gate caught it — agreement is not correctness. So the assertion here is
// STRUCTURAL, not merely mutual: every tier's probe must carry the BIP-143
// scriptCode-varint-strip cascade `02fd009f63` (`<fd00> OP_LESSTHAN OP_IF`),
// which `emitStripScriptCodeVarint` emits ONLY on the `_codePart`-relative
// live-state path — never on the fixed-width path, never on the discard
// shortcut. Its absence IS the finding.
//
// The matched control is the same contract with a `bigint` sibling: no
// variable-length property, the fixed-width split path, correct all along, and
// byte-identical across the seven both before and after.
//
// Executed companion (real @bsv/sdk Script VM, deploy → update → terminal
// read): `packages/runar-testing/src/__tests__/stale-state-unrelated-varlen-vm.test.ts`.
// ---------------------------------------------------------------------------

/** Hex of `<fd00> OP_LESSTHAN OP_IF` — the live-state deserialization path. */
const LIVE_STATE_MARKER_HEX = '02fd009f63';

/**
 * A single TERMINAL method reading only the fixed-size `count`. The contract
 * carries no continuation builder, so the marker above appears if and only if
 * this method reads live state.
 */
function staleStateProbeSource(siblingType: string): string {
  const typeImport =
    siblingType === 'ByteString' ? `import type { ByteString } from 'runar-lang';\n` : '';
  return `import { StatefulSmartContract, assert } from 'runar-lang';
${typeImport}class StaleStateProbe extends StatefulSmartContract {
  count: bigint;
  tag: ${siblingType};
  constructor(count: bigint, tag: ${siblingType}) {
    super(count, tag);
    this.count = count;
    this.tag = tag;
  }
  public check(expected: bigint): void { assert(this.count === expected); }
}
`;
}

const STALE_STATE_TIERS: { name: string; skip: boolean; run: (ir: string) => CompilerOutput }[] = [
  { name: 'Go', skip: !hasGo, run: runGoCompiler },
  { name: 'Rust', skip: !rustBinaryPath, run: runRustCompiler },
  { name: 'Python', skip: !hasPython, run: runPythonCompiler },
  { name: 'Zig', skip: !zigBinaryPath, run: runZigCompiler },
  { name: 'Ruby', skip: !rubyScriptPath, run: runRubyCompiler },
  { name: 'Java', skip: !javaJarPath, run: runJavaCompiler },
];

describe('Cross-compiler: a terminal read sees live state despite a var-length sibling', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-stale-state-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  /** Lower `source` to ANF with TS, write the IR, and return {irPath, tsHex}. Memoised by name. */
  const lowered = new Map<string, { irPath: string; tsHex: string }>();
  function lowerProbeToIr(source: string, name: string): { irPath: string; tsHex: string } {
    const hit = lowered.get(name);
    if (hit) return hit;
    const tsResult = compile(source);
    if (!tsResult.success) {
      throw new Error(tsCompileErrors(name, tsResult.diagnostics));
    }
    const irPath = join(tempDir, `${name}.anf.json`);
    writeFileSync(irPath, anfToJson(tsResult.anf!));
    const out = { irPath, tsHex: (tsResult.scriptHex as string).toLowerCase() };
    lowered.set(name, out);
    return out;
  }
  const varlen = () => lowerProbeToIr(staleStateProbeSource('ByteString'), 'StaleStateProbe-varlen');
  const control = () => lowerProbeToIr(staleStateProbeSource('bigint'), 'StaleStateProbe-control');

  // GK-GAP-011: one case per tier, so an absent tier reports SKIPPED instead
  // of being dropped inside a case that still reports PASSED.
  it('TS reads the live state section, not the deploy-time placeholder (reference)', () => {
    expect(
      varlen().tsHex,
      'TS: the terminal read of `count` skipped state deserialization entirely and ' +
        'compiled to the deploy-time constructor placeholder',
    ).toContain(LIVE_STATE_MARKER_HEX);
  });

  for (const tier of STALE_STATE_TIERS) {
    it.skipIf(tier.skip)(`${tier.name} reads the live state section, not the deploy-time placeholder`, () => {
      const probe = varlen();
      const hex = requireHex(tier.run(probe.irPath), tier.name, 'StaleStateProbe-varlen')
        .toLowerCase();
      expect(
        hex,
        `${tier.name}: the terminal read of \`count\` skipped state deserialization ` +
          'and compiled to the deploy-time constructor placeholder',
      ).toContain(LIVE_STATE_MARKER_HEX);
      expect(hex, `${tier.name} diverges from the TS reference`).toBe(probe.tsHex);
    }, 180_000);
  }

  it('TS: the control without a var-length sibling does not provision _codePart (reference)', () => {
    // No variable-length property, so the fixed-width split path applies and
    // `_codePart` is genuinely not needed. The marker must stay absent — the
    // fix must not provision `_codePart` unconditionally.
    expect(control().tsHex).not.toContain(LIVE_STATE_MARKER_HEX);
  });

  for (const tier of STALE_STATE_TIERS) {
    it.skipIf(tier.skip)(`${tier.name}: the control without a var-length sibling is byte-identical to TS`, () => {
      const c = control();
      const hex = requireHex(tier.run(c.irPath), tier.name, 'StaleStateProbe-control')
        .toLowerCase();
      expect(hex, `${tier.name} diverges from the TS reference`).toBe(c.tsHex);
      expect(hex).not.toContain(LIVE_STATE_MARKER_HEX);
    }, 180_000);
  }
});

// ---------------------------------------------------------------------------
// Mixed add/sub constant chain — 7 tiers, both fold modes
// ---------------------------------------------------------------------------
//
// N-001. Zig alone carried peephole reassociation rules 29/30
// (`PUSH a OP_ADD PUSH b OP_SUB -> PUSH(a-b) OP_ADD` and the sub/add mirror).
// No other tier, TS included, has them, so `x + 5n - 3n` compiled to
// `5293009c` in Zig and `55935394009c` in the other six. No conformance
// fixture has the shape, which is why the golden suite stayed green.
//
// What this proves: for each mixed add/sub shape, every tier lowers the same
// TS-produced ANF to the TS reference bytes, with the IR generated under fold
// OFF and fold ON. The TS hex is also pinned literally so that all seven
// drifting together still fails.
// What it does not prove: that the shapes behave correctly on-chain (the
// unrewritten opcodes are what every tier already emitted for these shapes),
// or parity of the source-level frontends (covered by the conformance runner).
// ---------------------------------------------------------------------------

function reassocProbeSource(expr: string): string {
  return `import { SmartContract, assert } from 'runar-lang';
class Reassoc extends SmartContract {
  readonly target: bigint;
  constructor(target: bigint) { super(target); this.target = target; }
  public unlock(x: bigint) { assert(${expr} == this.target); }
}
`;
}

const REASSOC_SHAPES = [
  // PUSH5 ADD PUSH3 SUB <target> NUMEQUAL — Zig's removed rule 29 gave 52 93 (PUSH2 ADD).
  { label: 'add then sub', expr: 'x + 5n - 3n', hex: '55935394009c' },
  // PUSH3 SUB PUSH7 ADD — Zig's removed rule 30 gave PUSH4 ADD.
  { label: 'sub then add', expr: 'x - 3n + 7n', hex: '53945793009c' },
  // PUSH7 SUB PUSH3 ADD — Zig's removed rule 30 gave PUSH4 SUB.
  { label: 'sub then add, a > b', expr: 'x - 7n + 3n', hex: '57945393009c' },
] as const;

const REASSOC_TIERS: { name: string; skip: boolean; run: (ir: string) => CompilerOutput }[] = [
  { name: 'Go', skip: !hasGo, run: runGoCompiler },
  { name: 'Rust', skip: !rustBinaryPath, run: runRustCompiler },
  { name: 'Python', skip: !hasPython, run: runPythonCompiler },
  { name: 'Zig', skip: !zigBinaryPath, run: runZigCompiler },
  { name: 'Ruby', skip: !rubyScriptPath, run: runRubyCompiler },
  { name: 'Java', skip: !javaJarPath, run: runJavaCompiler },
];

describe('Cross-compiler: a mixed add/sub constant chain is byte-identical in all 7 tiers', () => {
  let tempDir: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-reassoc-'));
  });

  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  /** TS-lower one shape and write its IR. Memoised by name. */
  const lowered = new Map<string, { irPath: string; tsHex: string }>();
  function lowerShape(expr: string, foldOff: boolean, name: string): { irPath: string; tsHex: string } {
    const hit = lowered.get(name);
    if (hit) return hit;
    const tsResult = compile(reassocProbeSource(expr), { disableConstantFolding: foldOff });
    if (!tsResult.success) {
      throw new Error(tsCompileErrors(name, tsResult.diagnostics));
    }
    const irPath = join(tempDir, `${name}.anf.json`);
    writeFileSync(irPath, anfToJson(tsResult.anf!));
    const out = { irPath, tsHex: (tsResult.scriptHex as string).toLowerCase() };
    lowered.set(name, out);
    return out;
  }

  // GK-GAP-011: one case per tier, so an absent tier reports SKIPPED instead
  // of being dropped inside a case that still reports PASSED.
  for (const { label, expr, hex } of REASSOC_SHAPES) {
    for (const foldOff of [true, false]) {
      const mode = foldOff ? 'fold OFF' : 'fold ON';
      const name = `Reassoc-${label.replace(/[^a-z]+/gi, '-')}-${foldOff ? 'off' : 'on'}`;

      it(`${label} (\`${expr}\`, ${mode}): TS reference bytes`, () => {
        expect(lowerShape(expr, foldOff, name).tsHex, 'TS reference bytes moved').toBe(hex);
      });

      for (const tier of REASSOC_TIERS) {
        it.skipIf(tier.skip)(`${label} (\`${expr}\`, ${mode}) matches the TS reference in ${tier.name}`, () => {
          const { irPath, tsHex } = lowerShape(expr, foldOff, name);
          const tierHex = requireHex(tier.run(irPath), tier.name, name).toLowerCase();
          expect(tierHex, `${tier.name} diverges from the TS reference`).toBe(tsHex);
        }, 180_000);
      }
    }
  }
});

// ---------------------------------------------------------------------------
// D15: every IR loader refuses a SigHashPreimage state property
// ---------------------------------------------------------------------------

describe('D15: Preimage{Write,Read} state fields are refused on the IR path in every tier', () => {
  const tiers: Array<{ name: string; skip: boolean; run: (p: string) => CompilerOutput }> = [
    { name: 'Go', skip: !hasGo, run: runGoCompiler },
    { name: 'Rust', skip: !hasRust || rustBinaryPath === null, run: runRustCompiler },
    { name: 'Python', skip: !hasPython, run: runPythonCompiler },
    { name: 'Zig', skip: zigBinaryPath === null, run: runZigCompiler },
    { name: 'Ruby', skip: !rubyScriptPath, run: runRubyCompiler },
    { name: 'Java', skip: !javaJarPath, run: runJavaCompiler },
  ];
  let tempDir: string;
  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'runar-cross-d15-'));
  });
  afterAll(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  });

  for (const [name, source] of [
    ['PreimageStateWrite', PREIMAGE_STATE_WRITE_SOURCE],
    ['PreimageStateRead', PREIMAGE_STATE_READ_SOURCE],
  ] as const) {
    const lowered = (): ANFProgram => {
      expect(IR_ONLY_SOURCES.has(source)).toBe(true);
      const parsed = parse(source, 'Contract.runar.ts');
      if (!parsed.contract) throw new Error(parsed.errors.map((e) => e.message).join('; '));
      return lowerToANF(parsed.contract);
    };

    it(`TS refuses ${name} at compile (D9) and at compileFromANF (D15)`, () => {
      const r = compileSource(source, { disableConstantFolding: true });
      expect(r.success).toBe(false);
      expect(r.diagnostics.map((d) => d.message).join('\n')).toContain(D9_PREIMAGE_STATE);
      expect(() => compileFromANF(lowered(), { disableConstantFolding: true })).toThrow(D9_PREIMAGE_STATE);
    });

    for (const tier of tiers) {
      it.skipIf(tier.skip)(`D15 ${tier.name} refuses ${name} ANF IR with the D9 text`, () => {
        const irPath = join(tempDir, `${name}-${tier.name}.anf.json`);
        writeFileSync(irPath, anfToJson(lowered()));
        const out = tier.run(irPath);
        expect(out.hex, `${tier.name} accepted ${name}`).toBeNull();
        expect(out.stderr).toContain(D9_PREIMAGE_STATE);
      });
    }
  }
});
