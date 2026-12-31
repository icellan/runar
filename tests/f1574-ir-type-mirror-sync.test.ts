import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

// F-1574 (CL-DOC-042) — runar-ir-schema and runar-compiler each declare the
// AST and IR types, and TypeScript does not report a field that only one copy
// has. This compares the two copies with comments and white space removed. The
// artifact types have their own gate (r245-artifact-definition-sync.test.ts).

const REPO = resolve(__dirname, '..');

const code = (path: string): string[] =>
  readFileSync(resolve(REPO, path), 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|\s)\/\/.*$/gm, '')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l !== '');

/** Declarations that only the compiler needs. None is part of the wire format. */
const COMPILER_ONLY: Record<string, string[]> = {
  'anf-ir.ts': [
    "export const PRESERVE = Symbol('runar.anf.preserve');",
    '[PRESERVE]?: boolean;',
    'export const MAX_LOOP_COUNT = 10000;',
  ],
  'stack-ir.ts': [],
  'runar-ast.ts': [],
};

describe('F-1574: the two copies of the IR types agree', () => {
  for (const [file, only] of Object.entries(COMPILER_ONLY)) {
    it(file, () => {
      const compiler = code(`packages/runar-compiler/src/ir/${file}`);
      for (const line of only) expect(compiler).toContain(line);
      const schema = code(`packages/runar-ir-schema/src/${file}`);
      expect(schema.length).toBeGreaterThan(20);
      expect(schema).toEqual(compiler.filter((l) => !only.includes(l)));
    });
  }
});
