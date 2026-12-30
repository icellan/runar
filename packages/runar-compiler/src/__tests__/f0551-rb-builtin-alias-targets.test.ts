import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * F-0551: the .runar.rb alias tables of all seven tiers mapped
 * `extract_nsequence` to `extractNSequence`, which is not a builtin.
 *
 * Proves: each `extract*` name that a tier's .runar.rb parser source mentions
 * as a string is a builtin. The alias tables hold the only such strings.
 * Does not prove: that a snake_case spelling maps to the right builtin.
 */
const REPO_ROOT = join(__dirname, '..', '..', '..', '..');
const PARSERS: Record<string, string> = {
  ts: 'packages/runar-compiler/src/passes/01-parse-ruby.ts',
  go: 'compilers/go/frontend/parser_ruby.go',
  rust: 'compilers/rust/src/frontend/parser_ruby.rs',
  python: 'compilers/python/runar_compiler/frontend/parser_ruby.py',
  zig: 'compilers/zig/src/passes/parse_ruby.zig',
  ruby: 'compilers/ruby/lib/runar_compiler/frontend/parser_ruby.rb',
  java: 'compilers/java/src/main/java/runar/compiler/frontend/RbParser.java',
};

const BUILTINS = new Set(
  [...readFileSync(join(REPO_ROOT, 'packages/runar-compiler/src/passes/03-typecheck.ts'), 'utf8')
    .matchAll(/^  \['(extract\w+)',\s*\{ params:/gm)].map((m) => m[1]!),
);

describe('F-0551: .runar.rb aliases of the preimage extractors name builtins', () => {
  for (const [tier, path] of Object.entries(PARSERS)) {
    it(tier, () => {
      const names = [...readFileSync(join(REPO_ROOT, path), 'utf8').matchAll(/['"](extract[A-Z]\w*)['"]/g)].map((m) => m[1]!);
      expect(names.length).toBeGreaterThan(5);
      expect(names.filter((n) => !BUILTINS.has(n))).toEqual([]);
    });
  }
});
