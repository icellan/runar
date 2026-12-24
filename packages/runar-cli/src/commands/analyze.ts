/**
 * CLI command: runar analyze — analyze compiled Bitcoin Script for issues.
 *
 * Accepts input as:
 *   - Hex string: runar analyze 76a90088ac
 *   - .hex file:  runar analyze expected-script.hex
 *   - Artifact:   runar analyze artifacts/Counter.json (reads "script" field)
 */

import { readFileSync, existsSync } from 'node:fs';
import { InputLimits } from 'runar-ir-schema';
import { readBoundedFile } from '../input-bounds.js';
import { extname } from 'node:path';
import { analyzeScript } from 'runar-testing';
import type { AnalysisResult, FindingSeverity, RawScriptSpan } from 'runar-testing';

export interface AnalyzeOptions {
  json?: boolean;
  verbose?: boolean;
  severity?: string;
}

interface ResolvedInput {
  hex: string;
  rawScriptSpans?: RawScriptSpan[];
}

/**
 * Resolve the input to a hex script string. When the input is an artifact
 * JSON, also surfaces the `rawScriptSpans` so the analyzer can skip opaque
 * `asm({...})` regions.
 */
function resolveInput(input: string): ResolvedInput {
  // "-" reads hex from stdin
  if (input === '-') {
    return { hex: readFileSync(0, 'utf-8').trim() };
  }

  // Check if input is a file path
  if (existsSync(input)) {
    const ext = extname(input).toLowerCase();

    if (ext === '.json') {
      // Read artifact JSON and extract the "script" field
      const content = readBoundedFile(input, InputLimits.MAX_IR_BYTES);
      const artifact = JSON.parse(content);
      if (typeof artifact.script !== 'string') {
        throw new Error(`Artifact JSON at ${input} does not contain a "script" field`);
      }
      const spans = Array.isArray(artifact.rawScriptSpans)
        ? (artifact.rawScriptSpans as RawScriptSpan[])
        : undefined;
      return { hex: artifact.script, rawScriptSpans: spans };
    }

    // .hex file or any other file — read as raw hex
    // A hex FILE holds two characters per script byte, so the bound is the
    // script limit doubled, not the script limit.
    return { hex: readBoundedFile(input, InputLimits.MAX_SCRIPT_BYTES * 2).trim() };
  }

  // Anything that looks like a path but does not exist is a missing file, not
  // a hex string (hex never contains a path separator or a file extension).
  if (/[\\/]/.test(input) || /\.(json|hex)$/i.test(input)) {
    throw new Error(`File not found: ${input}`);
  }

  // Assume it's a hex string
  return { hex: input };
}

const SEVERITY_COLORS: Record<FindingSeverity, string> = {
  error: '\x1b[31m',   // red
  warning: '\x1b[33m', // yellow
  info: '\x1b[36m',    // cyan
};
const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';

const SEVERITY_LEVELS: FindingSeverity[] = ['error', 'warning', 'info'];

/**
 * Validate --severity. An unrecognised value used to give indexOf() === -1,
 * which filtered out every finding and printed "No issues found.".
 */
function parseSeverity(value: string | undefined): FindingSeverity {
  if (value === undefined || value === '') return 'info';
  if (!(SEVERITY_LEVELS as string[]).includes(value)) {
    throw new Error(
      `Invalid --severity "${value}": expected one of ${SEVERITY_LEVELS.join(', ')}`,
    );
  }
  return value as FindingSeverity;
}

function filterFindings(result: AnalysisResult, minSeverity: FindingSeverity) {
  const minLevel = SEVERITY_LEVELS.indexOf(minSeverity);
  return result.findings.filter(
    (f) => SEVERITY_LEVELS.indexOf(f.severity) <= minLevel,
  );
}

/**
 * Print analysis results in human-readable format.
 */
function printResults(result: AnalysisResult, options: AnalyzeOptions): void {
  const filtered = filterFindings(result, parseSeverity(options.severity));

  // Header
  console.log(`${BOLD}Script Analysis${RESET} (${result.scriptSize} bytes)`);
  console.log('');

  if (filtered.length === 0) {
    console.log('  No issues found.');
  } else {
    for (const finding of filtered) {
      const color = SEVERITY_COLORS[finding.severity];
      const severity = finding.severity.toUpperCase().padEnd(7);
      const offset = finding.offset !== undefined ? ` [offset ${finding.offset}]` : '';
      const opcode = finding.opcode ? ` (${finding.opcode})` : '';
      console.log(`  ${color}${severity}${RESET} ${finding.code}${offset}${opcode}`);
      console.log(`          ${finding.message}`);
      if (finding.path) {
        console.log(`          path: ${finding.path}`);
      }
    }
  }

  console.log('');

  // Summary
  const s = result.summary;
  console.log(`${BOLD}Summary${RESET}`);
  console.log(`  Paths: ${s.totalPaths} total, ${s.reachablePaths} reachable`);
  console.log(`  Sig checks: ${s.pathsWithCheckSig} with, ${s.pathsWithoutCheckSig} without`);
  console.log(`  Script size: ${s.scriptSizeBytes} bytes`);

  if (options.verbose && result.paths.length > 0) {
    console.log('');
    console.log(`${BOLD}Execution Paths${RESET}`);
    for (const path of result.paths) {
      const sig = path.hasCheckSig ? 'sig' : 'NO-SIG';
      console.log(`  [${path.id}] ${path.description} (stack: ${path.stackDepthAtEnd}, ${sig})`);
    }
  }

  // Error counts
  const errors = filtered.filter((f) => f.severity === 'error').length;
  const warnings = filtered.filter((f) => f.severity === 'warning').length;
  const infos = filtered.filter((f) => f.severity === 'info').length;

  console.log('');
  console.log(
    `  ${errors} error(s), ${warnings} warning(s), ${infos} info(s)`,
  );
}

/**
 * CLI action handler for the analyze command.
 */
export async function analyzeCommand(
  input: string,
  options: AnalyzeOptions,
): Promise<void> {
  try {
    const minSeverity = parseSeverity(options.severity);
    const resolved = resolveInput(input);
    const result = analyzeScript(resolved.hex, {
      rawScriptSpans: resolved.rawScriptSpans,
    });

    if (options.json) {
      console.log(
        JSON.stringify(
          { ...result, findings: filterFindings(result, minSeverity) },
          null,
          2,
        ),
      );
    } else {
      printResults(result, options);
    }

    // Exit with non-zero if there are errors
    const hasErrors = result.findings.some((f) => f.severity === 'error');
    if (hasErrors) {
      process.exitCode = 1;
    }
  } catch (err) {
    console.error(
      `Error: ${err instanceof Error ? err.message : String(err)}`,
    );
    process.exitCode = 1;
  }
}
