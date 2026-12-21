// ---------------------------------------------------------------------------
// runar-cli/commands/compile.ts — Compile Rúnar contracts
// ---------------------------------------------------------------------------

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { InputLimits, CanonicalJsonError } from 'runar-ir-schema';

interface CompileOptions {
  output: string;
  ir?: boolean;
  asm?: boolean;
  disableConstantFolding?: boolean;
  disablePeephole?: boolean;
  disableEcOptimizer?: boolean;
  fromIr?: string;
  hex?: boolean;
  parseOnly?: boolean;
  emitSourceMap?: string;
  verifyLean?: boolean;
  verifyLeanDirect?: boolean;
}

interface LeanVerifyOutput {
  schemaVersion?: number;
  name: string;
  ok: boolean;
  byteMatch: boolean | null;
  certified: boolean;
  cleanStack?: boolean;
  minimalData?: boolean;
  fullWrapper?: boolean;
  activePinAligned?: boolean;
  cleanStackTheorem?: string | null;
  fullWrapperTheorem?: string | null;
  methodTheorems?: Array<{ method: string; theorem: string; armKind: string }>;
  compiledBytes: number;
  certificate: {
    theorem: string;
    deployment: string;
    fold: string;
    compilerAxioms: number;
    nativeDecideInTCB: boolean;
    wrapperTheorem?: string;
  } | null;
  error: string | null;
}

/** Strict fail-closed validation of `runarVerify --json` output (Waves 57 & 66, R7):
 * requires `schemaVersion === 2`, explicit positive booleans on every consensus hardening gate,
 * exact `byteMatch === true`, matching `fold` mode, `deployment === 'direct'` when `requireDirect`,
 * and a non-null certificate with a valid theorem string and zero-axiom / zero-native_decide TCB. */
function validateStrictLeanVerifyOutput(
  leanRes: LeanVerifyOutput,
  expected: { foldOn: boolean; requireDirect?: boolean },
): string | null {
  if (leanRes.schemaVersion !== 2) {
    return leanRes.error ?? `unexpected runarVerify schemaVersion (expected 2, got ${String(leanRes.schemaVersion)})`;
  }
  if (leanRes.ok !== true) {
    return leanRes.error ?? 'runarVerify reported ok !== true';
  }
  if (leanRes.byteMatch !== true) {
    return leanRes.error ?? `byteMatch must be true (got ${String(leanRes.byteMatch)})`;
  }
  if (leanRes.certified !== true) {
    return leanRes.error ?? 'contract is not certified by Lean';
  }
  if (leanRes.cleanStack !== true) {
    return leanRes.error ?? `cleanStack must be true (got ${String(leanRes.cleanStack)})`;
  }
  if (leanRes.minimalData !== true) {
    return leanRes.error ?? `minimalData must be true (got ${String(leanRes.minimalData)})`;
  }
  if (leanRes.fullWrapper !== true) {
    return leanRes.error ?? `fullWrapper must be true (got ${String(leanRes.fullWrapper)})`;
  }
  if (leanRes.activePinAligned !== true) {
    return leanRes.error ?? `activePinAligned must be true (got ${String(leanRes.activePinAligned)})`;
  }
  if (
    !leanRes.certificate ||
    typeof leanRes.certificate.theorem !== 'string' ||
    leanRes.certificate.theorem.length === 0
  ) {
    return leanRes.error ?? 'missing Lean verification certificate';
  }
  const expectedFold = expected.foldOn ? 'fold-on' : 'fold-off';
  if (leanRes.certificate.fold !== expectedFold) {
    return `Lean certificate fold mismatch (expected ${expectedFold}, got ${String(leanRes.certificate.fold)})`;
  }
  if (expected.requireDirect && leanRes.certificate.deployment !== 'direct') {
    return `Lean certificate deployment must be "direct" when --verify-lean-direct is set (got ${String(leanRes.certificate.deployment)})`;
  }
  if (leanRes.certificate.compilerAxioms !== 0 || leanRes.certificate.nativeDecideInTCB !== false) {
    return 'unexpected trust-base parameters in Lean certificate';
  }
  return null;
}

/** Serialize an ANF program to the JSON shape accepted by Lean's `ANFProgram.fromString`. */
function serializeAnfForLean(anf: unknown): string {
  return JSON.stringify(anf, (_key, v) => {
    if (typeof v === 'bigint') {
      if (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) {
        return Number(v);
      }
      return `${v}n`;
    }
    return v;
  });
}

/** Locate the Lean `runarVerify` executable via `RUNAR_VERIFY_BIN` or workspace walk-up. */
function findRunarVerifyBin(startDir: string): string | null {
  const fromEnv = process.env['RUNAR_VERIFY_BIN'];
  if (fromEnv && fromEnv.length > 0) {
    return fs.existsSync(fromEnv) ? fromEnv : null;
  }
  let dir = path.resolve(startDir);
  while (true) {
    const candidate = path.join(dir, 'runar-verification', '.lake', 'build', 'bin', 'runarVerify');
    if (fs.existsSync(candidate)) return candidate;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

/** Compute lowercase hex SHA-256 of the raw locking-script bytes. */
function computeScriptSha256(scriptHex: string): string {
  return crypto.createHash('sha256').update(Buffer.from(scriptHex, 'hex')).digest('hex');
}

/** Invoke Lean's `runarVerify` binary to certify `(rawAnf, scriptHex)` in Fold-OFF/ON and
 * optional Pass 4.5 EC-optimization mode (`--ec-opt`), optionally forbidding canonical-ctor
 * template fallback (`--require-direct`). Writes `scriptHex` to a temp file (`script.hex`)
 * and passes it positionally rather than via `--hex <argv>` to avoid OS `E2BIG` argv limits. */
function verifyWithLean(
  rawAnf: unknown,
  scriptHex: string,
  foldOn: boolean,
  startDir: string,
  opts: { ecOptOn?: boolean; requireDirect?: boolean } = {},
): LeanVerifyOutput {
  const verifyBin = findRunarVerifyBin(startDir);
  if (!verifyBin) {
    throw new Error(
      'Lean verifier binary `runarVerify` not found. Build it with `cd runar-verification && lake build runarVerify` or set RUNAR_VERIFY_BIN.',
    );
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-cli-lean-verify-'));
  const irPath = path.join(tmpDir, 'contract.ir.json');
  const hexPath = path.join(tmpDir, 'script.hex');
  try {
    fs.writeFileSync(irPath, serializeAnfForLean(rawAnf), 'utf-8');
    fs.writeFileSync(hexPath, scriptHex, 'utf-8');
    const args: string[] = [];
    if (foldOn) args.push('--fold');
    if (opts.ecOptOn) args.push('--ec-opt');
    if (opts.requireDirect) args.push('--require-direct');
    args.push('--json', irPath, hexPath);
    let stdout: string;
    let exitedNonZero = false;
    try {
      stdout = execFileSync(verifyBin, args, {
        encoding: 'utf-8',
        maxBuffer: 16 * 1024 * 1024,
      });
    } catch (err) {
      exitedNonZero = true;
      const e = err as { stdout?: string; stderr?: string; message?: string };
      stdout = typeof e.stdout === 'string' && e.stdout.trim().length > 0 ? e.stdout : '';
      if (!stdout) {
        throw new Error(e.stderr?.trim() || e.message || 'runarVerify execution failed');
      }
    }
    const line = stdout.trim().split('\n').pop() ?? '';
    const parsed = JSON.parse(line) as LeanVerifyOutput;
    if (exitedNonZero) {
      return {
        ...parsed,
        ok: false,
        error: parsed.error ?? 'runarVerify exited with non-zero status',
      };
    }
    return parsed;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

interface CompilerDiagnosticLike {
  severity?: string;
  message?: string;
}

interface CompileResultLike {
  success: boolean;
  diagnostics?: CompilerDiagnosticLike[];
  anf?: unknown;
  artifact?: Record<string, unknown>;
}

function jsonWithBigInt(value: unknown): string {
  return JSON.stringify(
    value,
    (_key, v) => {
      if (typeof v === 'bigint') {
        return `${v}n`;
      }
      return v;
    },
    2,
  );
}

// GAP-011: source-map sourceFile values must be repo-relative (POSIX) so
// goldens stay stable across worktree paths and developer machines. Walk up
// from the source file looking for pnpm-workspace.yaml (the canonical repo
// root marker); fall back to the basename if no marker is found. Strings
// that aren't absolute paths (e.g. already-basename "Counter.runar.ts") are
// returned unchanged.
function repoRelativeFileName(absSourcePath: string): string {
  if (!path.isAbsolute(absSourcePath)) return absSourcePath;
  let dir = path.dirname(absSourcePath);
  while (true) {
    if (fs.existsSync(path.join(dir, 'pnpm-workspace.yaml'))) {
      return path.relative(dir, absSourcePath).split(path.sep).join('/');
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return path.basename(absSourcePath);
}

/**
 * Write `sm` (an artifact's sourceMap, or undefined) to `emitPath` as the
 * canonical `{"mappings":[...]}` object. When there is no sourceMap, writes
 * the empty `{"mappings":[]}` wrapper so downstream tooling can rely on a
 * uniform shape. Shared by every compile path so none can drop the request
 * (N-186).
 */
function writeSourceMapFile(emitPath: string, sm: unknown): string {
  const smPath = path.resolve(process.cwd(), emitPath);
  fs.mkdirSync(path.dirname(smPath), { recursive: true });
  const payload: { mappings: Array<{ sourceFile: string; [k: string]: unknown }> } =
    sm && typeof sm === 'object' && 'mappings' in (sm as Record<string, unknown>)
      ? (sm as { mappings: Array<{ sourceFile: string; [k: string]: unknown }> })
      : { mappings: [] };
  // GAP-011: normalize sourceFile to a repo-relative path (POSIX) so
  // goldens stay stable across worktree paths and developer machines.
  const normalized = {
    ...payload,
    mappings: payload.mappings.map((m) => ({
      ...m,
      sourceFile: repoRelativeFileName(m.sourceFile),
    })),
  };
  fs.writeFileSync(smPath, JSON.stringify(normalized, null, 2) + '\n');
  return smPath;
}

/**
 * Compile one or more Rúnar contract source files into artifact JSON.
 *
 * For each input file:
 * 1. Read the TypeScript source.
 * 2. Invoke the compiler pipeline (runar-compiler).
 * 3. Write the resulting artifact JSON to the output directory.
 * 4. Optionally print the ASM to stdout.
 */
export async function compileCommand(
  files: string[],
  options: CompileOptions,
): Promise<void> {
  // N-220: source files and --from-ir are mutually exclusive input modes.
  // The --from-ir branch below used to run and silently ignore `files`.
  // Same sentence as the Go (F-183) / Ruby (F-335) CLIs, naming this CLI's
  // own inputs.
  if (options.fromIr && files.length > 0) {
    console.error('Error: source files and --from-ir are mutually exclusive; pass exactly one');
    process.exitCode = 1;
    return;
  }

  const outputDir = path.resolve(process.cwd(), options.output);
  fs.mkdirSync(outputDir, { recursive: true });

  // Dynamically import the compiler to avoid hard failures if it's not
  // yet fully built (the compiler package may still be under development).
  type CompileFn = (
    source: string,
    options?: {
      fileName?: string;
      disableConstantFolding?: boolean;
      disablePeephole?: boolean;
      disableEcOptimizer?: boolean;
      validateOnly?: boolean;
    },
  ) => unknown;
  type CompileFromANFFn = (
    program: unknown,
    options?: {
      disableConstantFolding?: boolean;
      disablePeephole?: boolean;
      disableEcOptimizer?: boolean;
    },
  ) => { scriptHex: string; scriptAsm: string };
  type LoadANFFn = (json: string) => unknown;

  let compile: CompileFn | null = null;
  let compileFromANF: CompileFromANFFn | null = null;
  let loadANFFromJSON: LoadANFFn | null = null;
  try {
    // In monorepo/dev mode, prefer the source entry so conformance and CLI
    // runs always reflect the latest compiler implementation.
    const sourceEntry = path.resolve(process.cwd(), 'packages/runar-compiler/src/index.ts');
    if (fs.existsSync(sourceEntry)) {
      const compiler = (await import(pathToFileURL(sourceEntry).href)) as Record<string, unknown>;
      if (typeof compiler.compile === 'function') {
        compile = compiler.compile as CompileFn;
      }
      if (typeof compiler.compileFromANF === 'function') {
        compileFromANF = compiler.compileFromANF as CompileFromANFFn;
      }
      if (typeof compiler.loadANFFromJSON === 'function') {
        loadANFFromJSON = compiler.loadANFFromJSON as LoadANFFn;
      }
    }

    // Fallback for packaged/non-monorepo usage.
    if (!compile) {
      const moduleName = 'runar-compiler';
      const compiler = (await import(moduleName)) as Record<string, unknown>;
      if (typeof compiler.compile === 'function') {
        compile = compiler.compile as CompileFn;
      }
      if (!compileFromANF && typeof compiler.compileFromANF === 'function') {
        compileFromANF = compiler.compileFromANF as CompileFromANFFn;
      }
      if (!loadANFFromJSON && typeof compiler.loadANFFromJSON === 'function') {
        loadANFFromJSON = compiler.loadANFFromJSON as LoadANFFn;
      }
    }
  } catch {
    // Compiler not available — will fall back to error message below
  }

  // --from-ir mode: compile a single ANF IR JSON file straight to a
  // locking script. Skips parse/validate/typecheck/anf-lower entirely.
  if (options.fromIr) {
    if (!compileFromANF || !loadANFFromJSON) {
      console.error(
        '  Error: runar-compiler does not expose compileFromANF / loadANFFromJSON. Ensure the package is built.',
      );
      process.exitCode = 1;
      return;
    }

    const irPath = path.resolve(process.cwd(), options.fromIr);
    let irJson: string;
    try {
      irJson = fs.readFileSync(irPath, 'utf-8');
    } catch (err) {
      console.error(`  Error reading IR file: ${(err as Error).message}`);
      process.exitCode = 1;
      return;
    }

    // DoS-bound: reject oversized IR files at the CLI boundary so the
    // user gets a tier-agnostic, byte-precise error before the compiler
    // is even invoked. Matches the inner loadANFFromJSON guard but
    // surfaces a CLI-level message.
    const irByteLen = Buffer.byteLength(irJson, 'utf8');
    if (irByteLen > InputLimits.MAX_IR_BYTES) {
      const err = new CanonicalJsonError(
        'bytes',
        `IR file ${irPath} is ${irByteLen} bytes; limit is ${InputLimits.MAX_IR_BYTES}`,
        { limit: InputLimits.MAX_IR_BYTES, actual: irByteLen },
      );
      console.error(`  IR size error: ${err.message}`);
      process.exitCode = 1;
      return;
    }

    let program: unknown;
    try {
      program = loadANFFromJSON(irJson);
    } catch (err) {
      console.error(`  IR parse error: ${(err as Error).message}`);
      process.exitCode = 1;
      return;
    }

    let result: { scriptHex: string; scriptAsm: string };
    try {
      result = compileFromANF(program, {
        disableConstantFolding: options.disableConstantFolding,
        disablePeephole: options.disablePeephole,
        disableEcOptimizer: options.disableEcOptimizer,
      });
    } catch (err) {
      console.error(`  Compilation error: ${(err as Error).message}`);
      process.exitCode = 1;
      return;
    }

    // N-186: this branch never read --emit-source-map. An ANF IR carries no
    // source locations, so the map is the empty wrapper — the same file the
    // Go/Rust/Python/Ruby/Java/Zig CLIs write for an IR input.
    if (options.emitSourceMap) {
      writeSourceMapFile(options.emitSourceMap, undefined);
    }

    const baseName = path.basename(irPath, path.extname(irPath));
    let fromIrCertificate: (NonNullable<LeanVerifyOutput['certificate']> & { scriptSha256: string }) | undefined;
    if (options.verifyLean || options.verifyLeanDirect) {
      // Wave 57 (R8): `compileFromANF` intentionally skips Pass 4.25 constant folding
      // and enables Pass 4.5 EC optimization unless `--disable-ec-optimizer` is set.
      // Mirror the exact pass pipeline in Lean (`foldOn = false`, `ecOptOn = !disableEcOptimizer`).
      const foldOn = false;
      const ecOptOn = !options.disableEcOptimizer;
      let leanRes: LeanVerifyOutput;
      try {
        leanRes = verifyWithLean(program, result.scriptHex, foldOn, path.dirname(irPath), {
          ecOptOn,
          requireDirect: options.verifyLeanDirect,
        });
      } catch (err) {
        console.error(`  Lean verification error: ${(err as Error).message}`);
        process.exitCode = 1;
        return;
      }
      const strictErr = validateStrictLeanVerifyOutput(leanRes, {
        foldOn,
        requireDirect: options.verifyLeanDirect,
      });
      if (strictErr !== null) {
        console.error(`  Lean verification FAILED (${baseName}): ${strictErr}`);
        process.exitCode = 1;
        return;
      }
      fromIrCertificate = {
        ...leanRes.certificate!,
        scriptSha256: computeScriptSha256(result.scriptHex),
      };
      const certMsg = `  Lean verified (${baseName}): bytesMatch=${String(leanRes.byteMatch)} certified=${String(leanRes.certified)} theorem=${leanRes.certificate?.theorem ?? 'none'}`;
      if (options.hex) {
        console.error(certMsg);
      } else {
        console.log(certMsg);
      }
    }

    if (options.hex) {
      // Print only the hex on stdout; no other chatter so the output
      // can be piped into a hex-comparison harness.
      process.stdout.write(result.scriptHex + '\n');
      return;
    }

    const minimalArtifact: Record<string, unknown> = {
      contractName: (program as { contractName?: string }).contractName ?? baseName,
      script: result.scriptHex,
      asm: result.scriptAsm,
    };
    if (fromIrCertificate) {
      minimalArtifact.leanCertificate = fromIrCertificate;
    }
    const artifactPath = path.join(outputDir, `${baseName}.json`);
    fs.writeFileSync(artifactPath, JSON.stringify(minimalArtifact, null, 2) + '\n');
    console.log(`Compiling from IR: ${irPath}`);
    console.log(`  Artifact written: ${artifactPath}`);
    if (options.asm) {
      console.log('');
      console.log(`  ASM (${baseName}):`);
      console.log(`  ${result.scriptAsm}`);
      console.log('');
    }
    return;
  }

  // --parse-only requires source files. Bail out clearly so users don't
  // get the silent "0 succeeded, 0 failed" summary.
  if (options.parseOnly && files.length === 0) {
    console.error('  Error: --parse-only requires at least one source file.');
    process.exitCode = 1;
    return;
  }

  let successCount = 0;
  let errorCount = 0;

  for (const filePath of files) {
    const resolvedPath = path.resolve(process.cwd(), filePath);
    const baseName = path.basename(resolvedPath, path.extname(resolvedPath));

    if (!options.hex && !options.parseOnly) {
      console.log(`Compiling: ${resolvedPath}`);
    }

    // Read source
    let source: string;
    try {
      source = fs.readFileSync(resolvedPath, 'utf-8');
    } catch (err) {
      console.error(`  Error reading file: ${(err as Error).message}`);
      errorCount++;
      continue;
    }

    // Compile
    if (!compile) {
      console.error(
        '  Error: runar-compiler is not available. Ensure the package is built and installed.',
      );
      errorCount++;
      continue;
    }

    let compileResult: CompileResultLike;
    try {
      compileResult = compile(source, {
        fileName: resolvedPath,
        disableConstantFolding: options.disableConstantFolding,
        disablePeephole: options.disablePeephole,
        disableEcOptimizer: options.disableEcOptimizer,
        // N-415: the CLI's `--parse-only` is Pass 1 (parse) + Pass 2 (validate),
        // as in the six native CLIs and the conformance parser-only matrix; the
        // library's `parseOnly` option stops after Pass 1, so it is not used here.
        validateOnly: options.parseOnly,
      }) as CompileResultLike;
    } catch (err) {
      console.error(`  Compilation error: ${(err as Error).message}`);
      errorCount++;
      continue;
    }

    // CL-BUG-104: advisory (warning-severity) diagnostics go to stderr, one
    // per line, prefixed `warning: ` — matching the Rust
    // (`eprintln!("warning: {}", w)`) and Zig (`printDiagnostics`) tiers.
    // This runs before every output mode so --parse-only, --hex and the
    // artifact-writing path all report them, and it runs on the success path
    // too: the compiler used to go silent on exactly the compiles that
    // succeeded. Advisory only — the exit code and the emitted bytes are
    // untouched.
    for (const d of compileResult.diagnostics ?? []) {
      if (d.severity === 'warning' && typeof d.message === 'string' && d.message.length > 0) {
        console.error(`warning: ${d.message}`);
      }
    }

    // --parse-only mode: success means parse + (early-exit) succeeded with
    // no error diagnostics. There is no artifact to write — emit the same
    // "parser ok" marker as the other 6 compilers' --parse-only mode so
    // tooling (conformance runner, etc.) can rely on a uniform contract.
    if (options.parseOnly) {
      if (!compileResult.success) {
        const errors = (compileResult.diagnostics ?? [])
          .filter(d => d.severity === 'error')
          .map(d => d.message)
          .filter((m): m is string => typeof m === 'string' && m.length > 0);
        if (errors.length > 0) {
          console.error(`  Parse failed:`);
          for (const msg of errors) {
            console.error(`    - ${msg}`);
          }
        } else {
          console.error('  Parse failed.');
        }
        errorCount++;
        continue;
      }
      process.stdout.write('parser ok\n');
      successCount++;
      continue;
    }

    if (!compileResult.success || !compileResult.artifact) {
      // Keep the location. `compile()` attaches a `loc` to most diagnostics and
      // this used to `.map(d => d.message)` it away, so the reference tier
      // printed a bare sentence where all six native tiers print
      // `file:line:column: message`. A diagnostic with no `loc` (a parse
      // failure before any node exists) still prints — the location is
      // additive, never a filter.
      const errors = (compileResult.diagnostics ?? [])
        .filter(d => d.severity === 'error')
        .map(d => {
          const msg = d.message;
          if (typeof msg !== 'string' || msg.length === 0) return '';
          const loc = (d as { loc?: { file?: string; line?: number; column?: number } }).loc;
          if (!loc || typeof loc.line !== 'number') return msg;
          const where = [loc.file, loc.line, loc.column]
            .filter(v => v !== undefined && v !== null)
            .join(':');
          return `${where}: ${msg}`;
        })
        .filter((m): m is string => m.length > 0);

      if (errors.length > 0) {
        console.error(`  Compilation failed:`);
        for (const msg of errors) {
          console.error(`    - ${msg}`);
        }
      } else {
        console.error('  Compilation failed: no artifact produced.');
      }
      errorCount++;
      continue;
    }

    const artifact = { ...compileResult.artifact };
    if (options.ir && compileResult.anf) {
      artifact.ir = {
        ...(typeof artifact.ir === 'object' && artifact.ir !== null
          ? artifact.ir as Record<string, unknown>
          : {}),
        anf: compileResult.anf,
      };
    }

    // --verify-lean: translation-validate the compiled locking script against
    // Lean 4's zero-axiom `runarVerify` binary (byte-for-byte parity +
    // CompSim / ConstantFold / EcOptimize theorem certification).
    // Wave 54 (audit finding F8): always obtain the true pre-optimization Pass-4
    // ANF (with BOTH constant folding AND Pass 4.5 EC optimization disabled) so
    // Lean verifies every post-Pass-4 optimization inside its own proved pipeline.
    if (options.verifyLean || options.verifyLeanDirect) {
      const scriptHex = artifact['script'];
      if (typeof scriptHex !== 'string') {
        console.error('  Lean verification failed: artifact has no script hex.');
        errorCount++;
        continue;
      }
      const foldOn = !options.disableConstantFolding;
      const ecOptOn = !options.disableEcOptimizer;
      let rawAnf: unknown = compileResult.anf;
      if (foldOn || ecOptOn) {
        try {
          const rawResult = compile(source, {
            fileName: resolvedPath,
            disableConstantFolding: true,
            disablePeephole: options.disablePeephole,
            disableEcOptimizer: true,
          }) as CompileResultLike;
          if (!rawResult.success || !rawResult.anf) {
            console.error('  Lean verification failed: could not obtain pre-optimization Pass-4 ANF IR.');
            errorCount++;
            continue;
          }
          rawAnf = rawResult.anf;
        } catch (err) {
          console.error(`  Lean verification failed: ${(err as Error).message}`);
          errorCount++;
          continue;
        }
      }
      if (!rawAnf) {
        console.error('  Lean verification failed: compiler did not emit ANF IR.');
        errorCount++;
        continue;
      }
      let leanRes: LeanVerifyOutput;
      try {
        leanRes = verifyWithLean(rawAnf, scriptHex, foldOn, path.dirname(resolvedPath), {
          ecOptOn,
          requireDirect: options.verifyLeanDirect,
        });
      } catch (err) {
        console.error(`  Lean verification error: ${(err as Error).message}`);
        errorCount++;
        continue;
      }
      const strictErr = validateStrictLeanVerifyOutput(leanRes, {
        foldOn,
        requireDirect: options.verifyLeanDirect,
      });
      if (strictErr !== null) {
        console.error(`  Lean verification FAILED (${baseName}): ${strictErr}`);
        errorCount++;
        continue;
      }
      artifact.leanCertificate = {
        ...leanRes.certificate!,
        scriptSha256: computeScriptSha256(scriptHex),
      };
      const certMsg = `  Lean verified (${baseName}): bytesMatch=${String(leanRes.byteMatch)} certified=${String(leanRes.certified)} theorem=${leanRes.certificate?.theorem ?? 'none'}`;
      if (options.hex) {
        console.error(certMsg);
      } else {
        console.log(certMsg);
      }
    }

    // --hex mode: print only the script hex on stdout (no artifact file
    // written, no chatter). Matches the other 6 CLIs' --hex semantics for
    // source input and the --from-ir + --hex pipeline above.
    if (options.hex) {
      const scriptHex = artifact['script'];
      if (typeof scriptHex !== 'string') {
        console.error('  Error: artifact has no script hex.');
        errorCount++;
        continue;
      }
      // N-186: this branch used to `continue` before the --emit-source-map
      // block, silently dropping the requested map. Write it to a file (it
      // never touches stdout), then print the hex.
      if (options.emitSourceMap) {
        writeSourceMapFile(options.emitSourceMap, (artifact as { sourceMap?: unknown }).sourceMap);
      }
      process.stdout.write(scriptHex + '\n');
      successCount++;
      continue;
    }

    // Write artifact
    const artifactPath = path.join(outputDir, `${baseName}.json`);
    fs.writeFileSync(
      artifactPath,
      jsonWithBigInt(artifact) + '\n',
    );
    console.log(`  Artifact written: ${artifactPath}`);

    // --emit-source-map: write artifact.sourceMap to the requested path.
    // (The --hex branch above writes it too, before it prints; N-186.)
    if (options.emitSourceMap) {
      const smPath = writeSourceMapFile(options.emitSourceMap, (artifact as { sourceMap?: unknown }).sourceMap);
      console.log(`  Source map written: ${smPath}`);
    }

    // Print ASM if requested
    if (options.asm && typeof artifact['asm'] === 'string') {
      console.log('');
      console.log(`  ASM (${baseName}):`);
      console.log(`  ${artifact['asm']}`);
      console.log('');
    }

    successCount++;
  }

  // --hex / --parse-only modes are piping-friendly; suppress the summary so
  // stdout stays a clean machine-readable line (matches --from-ir + --hex).
  if (!options.hex && !options.parseOnly) {
    console.log('');
    console.log(
      `Compilation complete: ${successCount} succeeded, ${errorCount} failed`,
    );
  }

  if (errorCount > 0) {
    process.exitCode = 1;
  }
}
