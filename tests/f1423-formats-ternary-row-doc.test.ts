/**
 * F-1423: the ternary row of docs/formats/README.md had Python and Rust
 * swapped, and marked Move as supporting if-expressions.
 *
 * Proves: each surface's cell matches whether the TypeScript compiler's parser
 * for that surface produces a `ternary_expr` (read from the parser source).
 * Does not prove: the other six compilers.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');
const PARSERS: Record<string, string> = {
  TypeScript: '01-parse', Zig: '01-parse-zig', Solidity: '01-parse-sol', Move: '01-parse-move',
  Python: '01-parse-python', Ruby: '01-parse-ruby', Go: '01-parse-go', Rust: '01-parse-rust', Java: '01-parse-java',
};

describe('F-1423: ternary support row', () => {
  const lines = read('docs/formats/README.md').split('\n');
  const cells = (prefix: string) => lines.find((l) => l.startsWith(prefix))!.split('|').map((c) => c.trim()).slice(2, -1);

  it('matches the parsers', () => {
    const surfaces = cells('| Feature |');
    const row = cells('| Ternary expressions |');
    expect(surfaces).toHaveLength(9);
    const claimed = Object.fromEntries(surfaces.map((s, i) => [s, row[i]!.startsWith('Yes')]));
    const actual = Object.fromEntries(
      surfaces.map((s) => [s, read(`packages/runar-compiler/src/passes/${PARSERS[s]}.ts`).includes("kind: 'ternary_expr'")]),
    );
    expect(claimed).toEqual(actual);
  });
});
