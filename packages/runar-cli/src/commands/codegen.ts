// ---------------------------------------------------------------------------
// runar-cli/commands/codegen.ts — Generate typed contract wrappers
// ---------------------------------------------------------------------------

import * as fs from 'node:fs';
import * as path from 'node:path';
import { InputLimits } from 'runar-ir-schema';
import { readBoundedFile } from '../input-bounds.js';

interface CodegenOptions {
  output?: string;
  lang: string;
}

const SUPPORTED_LANGS = ['ts', 'go', 'rust', 'python', 'zig'];

/**
 * Simple glob expansion for artifact file patterns.
 * Uses a basic directory scan + pattern match to avoid dependency on
 * fs.globSync (which vitest's SSR transform doesn't handle correctly).
 */
function expandGlob(pattern: string): string[] {
  const dir = path.dirname(pattern);
  const base = path.basename(pattern);

  // Convert glob pattern to regex: * → [^/]*, ? → [^/]
  const regexStr = '^' + base
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]') + '$';
  const regex = new RegExp(regexStr);

  try {
    const resolvedDir = path.resolve(dir);
    const entries = fs.readdirSync(resolvedDir);
    return entries
      .filter((entry) => regex.test(entry))
      .map((entry) => path.join(resolvedDir, entry));
  } catch {
    return [];
  }
}

/** Convert camelCase/PascalCase to snake_case for file naming. */
function toSnakeCase(name: string): string {
  return name
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase();
}

export async function codegenCommand(patterns: string[], options: CodegenOptions): Promise<void> {
  if (!SUPPORTED_LANGS.includes(options.lang)) {
    console.error(`Error: language '${options.lang}' is not supported. Available: ${SUPPORTED_LANGS.join(', ')}`);
    process.exitCode = 1;
    return;
  }

  // Expand glob patterns (handles quoted globs on Windows / shells that don't expand)
  const files: string[] = [];
  for (const pattern of patterns) {
    if (pattern.includes('*') || pattern.includes('?')) {
      const matches = expandGlob(pattern);
      files.push(...matches);
    } else {
      files.push(pattern);
    }
  }

  if (files.length === 0) {
    console.error('Error: no artifact files matched.');
    process.exitCode = 1;
    return;
  }

  // Dynamically import the codegen functions from runar-sdk
  const { generateTypescript, generateGo, generateRust, generatePython, generateZig } = await import('runar-sdk/codegen');

  const generators: Record<string, { fn: (a: any) => string; ext: string; nameStyle: 'pascal' | 'snake' }> = {
    ts:     { fn: generateTypescript, ext: '.ts', nameStyle: 'pascal' },
    go:     { fn: generateGo,        ext: '.go', nameStyle: 'snake' },
    rust:   { fn: generateRust,      ext: '.rs', nameStyle: 'snake' },
    python: { fn: generatePython,    ext: '.py', nameStyle: 'snake' },
    zig:    { fn: generateZig,       ext: '.zig', nameStyle: 'snake' },
  };

  const { fn: generate, ext, nameStyle } = generators[options.lang]!;

  // F-1748: generate every wrapper before writing any, so that one unusable
  // artifact leaves the output directory as it was.
  const wrappers: { outputPath: string; code: string }[] = [];
  for (const file of files) {
    const resolvedPath = path.resolve(file);
    if (!fs.existsSync(resolvedPath)) {
      console.error(`Error: artifact not found: ${resolvedPath}`);
      process.exitCode = 1;
      return;
    }

    let artifact: any;
    try {
      const json = readBoundedFile(resolvedPath, InputLimits.MAX_IR_BYTES);
      artifact = JSON.parse(json);
    } catch (err) {
      console.error(`Error: failed to parse ${resolvedPath}: ${(err as Error).message}`);
      process.exitCode = 1;
      return;
    }

    let code: string;
    try {
      code = generate(artifact);
    } catch (err) {
      console.error(`Error: ${resolvedPath} is not a usable artifact: ${(err as Error).message}`);
      process.exitCode = 1;
      return;
    }

    const contractName = artifact.contractName ?? 'Contract';
    const outputDir = options.output
      ? path.resolve(options.output)
      : path.dirname(resolvedPath);
    const fileName = nameStyle === 'snake'
      ? `${toSnakeCase(contractName)}_contract${ext}`
      : `${contractName}Contract${ext}`;
    wrappers.push({ outputPath: path.join(outputDir, fileName), code });
  }

  for (const { outputPath, code } of wrappers) {
    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    fs.writeFileSync(outputPath, code, 'utf8');
    console.log(`Generated: ${outputPath}`);
  }

  if (wrappers.length > 1) {
    console.log(`\n${wrappers.length} wrappers generated.`);
  }
}
