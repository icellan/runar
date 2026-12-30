/**
 * F-1453: which loop shapes the guides say are accepted
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1453: which loop shapes the guides say are accepted', () => {
  it('zig.md and grammar.md allow the counted while loop that Zig compiles', () => {
    const r = compile(read('examples/zig/bounded-loop/BoundedLoop.runar.zig'), {
      fileName: 'BoundedLoop.runar.zig',
    });
    expect(r.success).toBe(true);
    expect(read('docs/formats/zig.md')).not.toContain('- `while` loops for contracts');
    const rule = read('spec/grammar.md').split('\n').find((l) => l.startsWith('- **While loops'))!;
    expect(rule).toContain('Zig');
    expect(rule).toContain('Move');
  });

  it('python.md does not call range half-open at both ends', () => {
    expect(read('docs/formats/python.md')).not.toContain('half-open at both ends');
  });

  it('zig.md shows a typed loop variable and says the declaration must be adjacent', () => {
    const doc = read('docs/formats/zig.md');
    expect(doc).toContain('var i: i64 = 0; while (i < N)');
    expect(doc).toContain('directly before the `while`');
  });
});
