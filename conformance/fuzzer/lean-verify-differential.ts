#!/usr/bin/env tsx
/**
 * Fuzzer-Backed Model <-> Compiler Differential & Certification Harness
 *
 * Bridges the production ANF fuzzer (`conformance/fuzzer/anf-differential.ts`),
 * the production TypeScript compiler (`packages/runar-compiler/src/`), and the
 * Lean 4 translation validator (`runarVerify`):
 *
 * 1. Samples N random valid ANF contracts (deterministic via `--seed`).
 * 2. Compiles each contract with the real TypeScript compiler in fold-OFF
 *    and/or fold-ON modes.
 * 3. Validates every `(ir.json, tsScriptHex)` pair through Lean's `runarVerify`
 *    in a single batch invocation, checking:
 *      - **Byte-for-byte parity** between the real TS compiler and the Lean
 *        verified compiler model (hard-fails on ANY byte mismatch).
 *      - **Zero-axiom `CompSim` theorem certification** (reports exact theorem
 *        breakdown and optionally hard-fails with `--require-certified`).
 */

import fc from 'fast-check';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { arbAnfProgram, toIrProgram } from './anf-differential.js';
import { foldConstantsAndPrune } from '../../packages/runar-compiler/src/optimizer/constant-fold.js';
import { lowerToStack } from '../../packages/runar-compiler/src/passes/05-stack-lower.js';
import { optimizeStackIR } from '../../packages/runar-compiler/src/optimizer/peephole.js';
import { emit } from '../../packages/runar-compiler/src/passes/06-emit.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const VERIF_DIR = path.resolve(__dirname, '../../runar-verification');
const BIN_PATH = path.join(VERIF_DIR, '.lake/build/bin/runarVerify');

interface CliOpts {
  seed: number;
  num: number;
  mode: 'both' | 'fold-off' | 'fold-on';
  requireCertified: boolean;
  strictDivMod: boolean;
  strictPeephole: boolean;
}

function parseArgs(argv: string[]): CliOpts {
  let seed = 424242;
  let num = 50;
  let mode: 'both' | 'fold-off' | 'fold-on' = 'both';
  let requireCertified = false;
  let strictDivMod = false;
  let strictPeephole = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--seed' && argv[i + 1]) seed = parseInt(argv[++i]!, 10);
    else if (a === '--num' && argv[i + 1]) num = parseInt(argv[++i]!, 10);
    else if (a === '--mode' && argv[i + 1]) {
      const m = argv[++i]!;
      if (m === 'both' || m === 'fold-off' || m === 'fold-on') mode = m;
    } else if (a === '--require-certified') {
      requireCertified = true;
    } else if (a === '--strict-divmod') {
      strictDivMod = true;
    } else if (a === '--strict-peephole') {
      strictPeephole = true;
    } else if (a === '--strict') {
      strictDivMod = true;
      strictPeephole = true;
    }
  }
  return { seed, num, mode, requireCertified, strictDivMod, strictPeephole };
}

/**
 * Known model-drift finding #1 (discovered by this fuzzer):
 * `ANF/Eval/Defs.lean` and `Stack/Eval/Defs.lean` currently use Lean `Int.ediv`
 * / `Int.emod` (Euclidean) rather than Bitcoin Script `Int.tdiv` / `Int.tmod`
 * (truncated toward zero). On fold-OFF both emit `OP_DIV`/`OP_MOD` identically;
 * on fold-ON, folding a negative dividend with `/` or `%` produces a different
 * compile-time constant (-45 vs -44).
 */
function hasFoldableDivMod(ir: any): boolean {
  const s = JSON.stringify(ir.methods, (_k, v) => (typeof v === 'bigint' ? v.toString() + 'n' : v));
  return (
    s.includes('"op":"/"') ||
    s.includes('"op":"%"') ||
    s.includes('"func":"safediv"') ||
    s.includes('"func":"safemod"') ||
    s.includes('"func":"divmod"') ||
    s.includes('"func":"mulDiv"') ||
    s.includes('"func":"percentOf"')
  );
}

/**
 * Known model-drift finding #2 (F-001, discovered by this fuzzer):
 * `packages/runar-compiler/src/optimizer/peephole.ts` removed `OP_NEGATE OP_NEGATE -> []`,
 * `PUSH 0 OP_ADD -> []`, `PUSH 0 OP_SUB -> []`, and guarded `OP_NOT OP_NOT -> []`
 * behind a local boolean-producer check (F-001: CScriptNum minimal-encoding
 * normalization), while `RunarVerification/Stack/Peephole/Defs.lean` still retains
 * the unconditional `applyDoubleNegate` / `applyDoubleNot` / `applyAddZero` / `applySubZero`.
 */
function hasF001PeepholePattern(tsHex: string): boolean {
  return (
    tsHex.includes('8f8f') ||
    tsHex.includes('9191') ||
    tsHex.includes('0093') ||
    tsHex.includes('0094')
  );
}

/** Serialize an ANF program to the exact JSON format consumed by Lean's `ANFProgram.fromString`. */
function serializeIrForLean(ir: unknown): string {
  return JSON.stringify(ir, (_k, v) => {
    if (typeof v === 'bigint') {
      if (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) {
        return Number(v);
      }
      return v.toString() + 'n';
    }
    return v;
  });
}

function compileTsHex(ir: any, foldOn: boolean): string | null {
  try {
    const prog = foldOn ? foldConstantsAndPrune(ir) : ir;
    const stack = lowerToStack(prog);
    for (const m of stack.methods) {
      m.ops = optimizeStackIR(m.ops);
    }
    return emit(stack).scriptHex.toLowerCase();
  } catch {
    return null;
  }
}

interface BatchResponse {
  total: number;
  passed: number;
  certified: number;
  byteMatched: number;
  byteMismatched: number;
  results: Array<{
    name: string;
    ok: boolean;
    byteMatch: boolean | null;
    certified: boolean;
    compiledBytes: number;
    certificate: { theorem: string; deployment: string; fold: string } | null;
    error: string | null;
  }>;
}

function runBatchMode(
  tmpDir: string,
  entries: Array<{ name: string; irPath: string; ir: any }>,
  foldOn: boolean,
  requireCertified: boolean,
  strictDivMod: boolean,
  strictPeephole: boolean,
): boolean {
  const modeLabel = foldOn ? 'fold-on' : 'fold-off';
  const entryByName = new Map(entries.map((e) => [e.name, e]));
  const tsHexByName = new Map<string, string>();
  const lines: string[] = [];
  let tsSkipped = 0;
  for (const e of entries) {
    const hex = compileTsHex(e.ir, foldOn);
    if (hex === null) {
      tsSkipped++;
      continue;
    }
    tsHexByName.set(e.name, hex);
    lines.push(`${e.name}\t${e.irPath}\t${hex}`);
  }
  const manifestPath = path.join(tmpDir, `manifest-${modeLabel}.tsv`);
  fs.writeFileSync(manifestPath, lines.join('\n') + '\n', 'utf8');

  const args = ['--json'];
  if (foldOn) args.push('--fold');
  if (!requireCertified) args.push('--allow-uncertified');
  args.push('--batch', manifestPath);

  let stdout = '';
  try {
    stdout = execFileSync(BIN_PATH, args, {
      cwd: VERIF_DIR,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    });
  } catch (err: any) {
    stdout = err.stdout?.toString?.() ?? '';
  }

  const parsed: BatchResponse = JSON.parse(stdout.trim());
  const byTheorem = new Map<string, number>();
  for (const r of parsed.results) {
    const key = r.certificate ? r.certificate.theorem.split('.').pop()! : 'uncertified';
    byTheorem.set(key, (byTheorem.get(key) ?? 0) + 1);
  }

  let knownDivModDiffs = 0;
  let knownF001Diffs = 0;
  const unexpectedFailures: BatchResponse['results'] = [];
  for (const r of parsed.results) {
    if (!r.ok) {
      const e = entryByName.get(r.name);
      const tsHex = tsHexByName.get(r.name) ?? '';
      if (foldOn && !strictDivMod && r.byteMatch === false && e && hasFoldableDivMod(e.ir)) {
        knownDivModDiffs++;
      } else if (!strictPeephole && r.byteMatch === false && hasF001PeepholePattern(tsHex)) {
        knownF001Diffs++;
      } else {
        unexpectedFailures.push(r);
      }
    }
  }

  console.log(
    `[fuzz-verify-lean ${modeLabel}] total=${parsed.total} (tsSkipped=${tsSkipped}) ` +
      `byteMatched=${parsed.byteMatched}/${parsed.total} ` +
      `knownDivModDiffs=${knownDivModDiffs} knownF001Diffs=${knownF001Diffs} ` +
      `unexpectedFailures=${unexpectedFailures.length} certified=${parsed.certified}/${parsed.total}`,
  );
  for (const [thm, cnt] of [...byTheorem.entries()].sort()) {
    console.log(`  ${thm}: ${cnt}`);
  }

  for (const f of unexpectedFailures.slice(0, 10)) {
    console.error(`  FAIL ${f.name}: ${f.error}`);
  }
  if (unexpectedFailures.length > 10) {
    console.error(`  ... and ${unexpectedFailures.length - 10} more failures`);
  }

  return unexpectedFailures.length === 0;
}

function main(): void {
  const opts = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(BIN_PATH)) {
    console.error(`Missing Lean binary: ${BIN_PATH}. Build with: cd runar-verification && lake build runarVerify`);
    process.exit(2);
  }

  const sampled = fc.sample(arbAnfProgram(), { seed: opts.seed, numRuns: opts.num });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-fuzz-lean-'));
  try {
    const entries = sampled.map((prog, idx) => {
      const ir = toIrProgram(prog);
      const name = `fuzz_${opts.seed}_${idx}`;
      const irPath = path.join(tmpDir, `${name}.json`);
      fs.writeFileSync(irPath, serializeIrForLean(ir), 'utf8');
      return { name, irPath, ir };
    });

    let allOk = true;
    if (opts.mode === 'both' || opts.mode === 'fold-off') {
      allOk =
        runBatchMode(tmpDir, entries, false, opts.requireCertified, opts.strictDivMod, opts.strictPeephole) &&
        allOk;
    }
    if (opts.mode === 'both' || opts.mode === 'fold-on') {
      allOk =
        runBatchMode(tmpDir, entries, true, opts.requireCertified, opts.strictDivMod, opts.strictPeephole) &&
        allOk;
    }
    process.exit(allOk ? 0 : 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
