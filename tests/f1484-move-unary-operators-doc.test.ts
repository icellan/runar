/**
 * F-1484: move.md states that unary - and ~ are accepted
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1484: move.md states that unary - and ~ are accepted', () => {
  it.each(['-', '~'])('the compiler accepts unary %s on the Move surface, as documented', (op) => {
    const src = `module M {
  use runar::types::{Int};
  struct M { target: Int }
  public fun go(contract: &M, x: Int) {
    assert!(${op}x == contract.target, 0);
  }
}
`;
    expect(compile(src, { fileName: 'M.runar.move' }).success).toBe(true);
    expect(read('docs/formats/move.md')).toContain(`unary \`${op}\``);
  });
});
