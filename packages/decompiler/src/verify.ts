/**
 * Forward-compile-and-compare oracle.
 *
 * Calls `runar-compiler`'s top-level `compile()` on a candidate source string
 * and byte-compares the result against a target script.
 */

import ts from 'typescript';
import { compile, compileFromANF } from 'runar-compiler';
import type { ANFProgram } from 'runar-compiler';
import { hexToBytes } from 'runar-testing';
import type { VerifyResult } from './types.js';

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function firstDiff(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return i;
  return a.length === b.length ? -1 : n;
}

export interface VerifyOptions {
  /** Filename passed to the parser. Defaults to `_Recovered.runar.ts`. */
  fileName?: string;
  /** If true, disable constant folding when re-compiling. Default: false. */
  disableConstantFolding?: boolean;
  /**
   * Strict round-trip: disable peephole + EC optimizer + constant fold.
   * Used when comparing against bytes produced without those passes
   * (e.g. pre-peephole conformance fixtures, hand-rolled scripts).
   */
  strict?: boolean;
}

/**
 * Why loading `source` as a TypeScript module could run code, or null when it
 * holds nothing but named imports from `runar-lang` and one contract class.
 *
 * Byte identity does not cover this: the Rúnar parser skips statements outside
 * the contract class, so source around an honest contract can carry anything.
 */
export function loadTimeCodeError(source: string): string | null {
  const file = ts.createSourceFile('_Recovered.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  let classes = 0;
  for (const stmt of file.statements) {
    if (ts.isImportDeclaration(stmt)) {
      const from = stmt.moduleSpecifier;
      if (stmt.importClause && ts.isStringLiteral(from) && from.text === 'runar-lang') continue;
      return 'recovered source imports something other than names from runar-lang';
    }
    // `export default Name;` reads a name and runs nothing.
    if (ts.isExportAssignment(stmt) && ts.isIdentifier(stmt.expression)) continue;
    if (!ts.isClassDeclaration(stmt)) return 'recovered source has a statement outside the contract class';
    if (++classes > 1) return 'recovered source declares more than one class';
    if (stmt.heritageClauses?.some(h => h.types.some(t => !ts.isIdentifier(t.expression)))) {
      return 'recovered source has a base class that is not a plain name';
    }
    if (hasDecorator(stmt)) return 'recovered source has a decorator';
    for (const member of stmt.members) {
      const isStatic = ts.canHaveModifiers(member)
        && ts.getModifiers(member)?.some(m => m.kind === ts.SyntaxKind.StaticKeyword);
      if (ts.isClassStaticBlockDeclaration(member) || isStatic) return 'recovered source has a static class member';
      if (member.name && !ts.isIdentifier(member.name)) return 'recovered source has a class member without a plain name';
      if (hasDecorator(member)) return 'recovered source has a decorator';
    }
  }
  return classes === 1 ? null : 'recovered source declares no class';
}

/** Is there a decorator anywhere in `node` that belongs to the class itself? */
function hasDecorator(node: ts.Node): boolean {
  if (ts.canHaveDecorators(node) && ts.getDecorators(node)?.length) return true;
  return ts.isFunctionLike(node) && node.parameters.some(p => !!ts.getDecorators(p)?.length);
}

export function verifyDecompilation(
  target: Uint8Array,
  candidate: string,
  opts: VerifyOptions = {},
): VerifyResult {
  const fileName = opts.fileName ?? '_Recovered.runar.ts';
  const loadTimeCode = loadTimeCodeError(candidate);
  if (loadTimeCode !== null) return { ok: false, kind: 'compile-error', message: loadTimeCode };
  // A compiler throw is a verdict, not an escape: callers (decompile(), the
  // refinement loop) treat the result as data. Mirrors verifyDecompilationAnf.
  let result: ReturnType<typeof compile>;
  try {
    result = compile(candidate, {
      fileName,
      disableConstantFolding: opts.disableConstantFolding ?? opts.strict ?? false,
      disablePeephole: opts.strict ?? false,
      disableEcOptimizer: opts.strict ?? false,
    });
  } catch (e: unknown) {
    const message = e instanceof Error ? e.message : String(e);
    return { ok: false, kind: 'compile-error', message };
  }

  if (!result.success || !result.scriptHex) {
    const errors = result.diagnostics.filter(d => d.severity === 'error');
    const message = errors.map(e => e.message).join('; ') || 'compilation failed';
    return { ok: false, kind: 'compile-error', message };
  }

  return compareBytes(target, hexToBytes(result.scriptHex));
}

/**
 * Verify a recovered ANF program by re-compiling it via `compileFromANF`
 * and byte-comparing against the target. Skips the TS parse step, so this
 * path works even before any `asm({...})` surface syntax lands.
 */
export function verifyDecompilationAnf(
  target: Uint8Array,
  candidate: ANFProgram,
  opts: VerifyOptions = {},
): VerifyResult {
  try {
    const result = compileFromANF(candidate, {
      disableConstantFolding: opts.disableConstantFolding ?? opts.strict ?? false,
      disablePeephole: opts.strict ?? false,
      disableEcOptimizer: opts.strict ?? false,
    });
    return compareBytes(target, hexToBytes(result.scriptHex));
  } catch (e: unknown) {
    const message = e instanceof Error ? e.message : String(e);
    return { ok: false, kind: 'compile-error', message };
  }
}

function compareBytes(target: Uint8Array, compiled: Uint8Array): VerifyResult {
  if (bytesEqual(compiled, target)) return { ok: true };
  const off = firstDiff(compiled, target);
  const sliceEnd = Math.min(off + 32, target.length);
  const candSliceEnd = Math.min(off + 32, compiled.length);
  return {
    ok: false,
    kind: 'byte-diff',
    divergenceOffset: off,
    targetSlice: target.slice(off, sliceEnd),
    candidateSlice: compiled.slice(off, candSliceEnd),
  };
}
