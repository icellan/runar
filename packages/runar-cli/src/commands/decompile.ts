/**
 * CLI command: runar decompile — recover Rúnar TypeScript source from
 * a Bitcoin Script byte stream.
 *
 * Accepts input as:
 *   - Hex string: runar decompile 76a90088ac
 *   - .hex file:  runar decompile expected-script.hex
 *   - Artifact:   runar decompile artifacts/P2PKH.json (reads the "script"
 *                 field, and the constructor slots, state fields and ANF that
 *                 say what the bytes alone cannot)
 *   - Stdin:      echo 76a90088ac | runar decompile -
 *
 * Recovered source goes to stdout. The exit code reflects the round-trip:
 *   0 — recovered source re-compiles to byte-identical input (full round-trip)
 *   1 — recovered source does not re-compile to identical bytes (partial)
 *   2 — input could not be processed (read error, malformed hex, truncated
 *       script) or the output could not be written
 */

import { readFileSync, existsSync, writeFileSync } from 'node:fs';
import { extname } from 'node:path';
import { decompile, type DecompileOptions as RecoveryOptions, type DecompileResult } from 'runar-decompiler';
import { loadANFFromJSON } from 'runar-compiler';
import { InputLimits } from 'runar-ir-schema';
import { hexToBytes } from 'runar-testing';
import { readBoundedFile } from '../input-bounds.js';

export interface DecompileOptions {
  outFile?: string;
  quiet?: boolean;
  /**
   * Force the raw_script path: skip templates and the symbolic recognizer,
   * wrap the entire input in a single `asm({...})` call, verify via
   * `compileFromANF`. Honest output for arbitrary byte streams — round-trips
   * byte-identically without claiming structural recovery.
   */
  raw?: boolean;
}

/** What an artifact JSON says beyond its script bytes. */
type ArtifactInfo = Pick<
  RecoveryOptions,
  'constructorSlots' | 'stateFields' | 'codeSeparatorIndex' | 'codeSeparatorIndices' | 'parentClass' | 'anf'
>;

interface ArtifactJson extends Omit<ArtifactInfo, 'anf'> {
  script?: unknown;
  scriptHex?: unknown;
  anf?: unknown;
}

function artifactInfo(artifact: ArtifactJson): ArtifactInfo {
  let anf: RecoveryOptions['anf'];
  if (artifact.anf !== undefined) {
    try {
      anf = loadANFFromJSON(JSON.stringify(artifact.anf));
    } catch {
      // The ANF only helps recovery. Without it the script is still decompiled
      // from its bytes, and the round-trip status reports what was achieved.
    }
  }
  return {
    // An artifact omits the key when it has no slots: that is knowledge, not
    // the "unknown" that leaving the option out means.
    constructorSlots: artifact.constructorSlots ?? [],
    stateFields: artifact.stateFields,
    codeSeparatorIndex: artifact.codeSeparatorIndex,
    codeSeparatorIndices: artifact.codeSeparatorIndices,
    parentClass: artifact.parentClass,
    anf,
  };
}

function resolveInput(input: string): { hex: string; info: ArtifactInfo } {
  if (input === '-') {
    return { hex: readFileSync(0, 'utf-8').trim(), info: {} };
  }
  if (existsSync(input)) {
    const ext = extname(input).toLowerCase();
    if (ext === '.json') {
      const content = readBoundedFile(input, InputLimits.MAX_IR_BYTES);
      const artifact = JSON.parse(content) as ArtifactJson;
      const hex = artifact.script ?? artifact.scriptHex;
      if (typeof hex !== 'string') {
        throw new Error(`Artifact JSON at ${input} does not contain a "script" or "scriptHex" field`);
      }
      return { hex, info: artifactInfo(artifact) };
    }
    // Two hex characters per script byte.
    return { hex: readBoundedFile(input, InputLimits.MAX_SCRIPT_BYTES * 2).trim(), info: {} };
  }
  return { hex: input, info: {} };
}

// Exit through process.exitCode, never process.exit(): on some platforms a
// write to a pipe is asynchronous, and process.exit() drops what is still
// queued (F-0476).
export function decompileCommand(input: string, opts: DecompileOptions): void {
  let bytes: Uint8Array;
  let result: DecompileResult;
  try {
    const { hex: rawHex, info } = resolveInput(input);
    const hex = rawHex.replace(/\s+/g, '');
    if (!/^[0-9a-fA-F]*$/.test(hex)) throw new Error('input is not valid hex');
    bytes = hexToBytes(hex);
    result = decompile(bytes, { ...info, raw: opts.raw === true });
    if (opts.outFile) {
      writeFileSync(opts.outFile, result.source);
    } else {
      process.stdout.write(result.source.endsWith('\n') ? result.source : `${result.source}\n`);
    }
  } catch (e: unknown) {
    process.stderr.write(`error: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exitCode = 2;
    return;
  }

  if (!opts.quiet) {
    if (result.ambiguousPlaceholderOffsets) {
      process.stderr.write(
        `\nwarning: the zero at byte ${result.ambiguousPlaceholderOffsets.join(', ')} may be a constructor placeholder; `
          + 'the script bytes cannot tell. Decompile the artifact JSON to resolve it.\n',
      );
    }
    if (result.ok) {
      process.stderr.write(`\n[round-trip OK] ${bytes.length} bytes recovered byte-identical\n`);
    } else if (result.diff) {
      process.stderr.write(
        `\n[round-trip PARTIAL] divergence at byte ${result.diff.divergenceOffset} (input is ${bytes.length} bytes)\n`,
      );
    } else {
      process.stderr.write('\n[round-trip FAILED] could not produce a verifiable candidate\n');
    }
  }

  process.exitCode = result.ok ? 0 : 1;
}
