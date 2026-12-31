/**
 * F-1599: bitwise operators bind looser than comparisons
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1599: bitwise operators bind looser than comparisons', () => {
  const py = (cond: string) => `from runar import SmartContract, Bigint, public, assert_

class M(SmartContract):
    m: Bigint

    def __init__(self, m: Bigint):
        super().__init__(m)
        self.m = m

    @public
    def go(self, x: Bigint):
        assert_(${cond})
`;

  it('refuses the unparenthesised form and accepts the parenthesised one', () => {
    expect(compile(py('x & self.m == self.m'), { fileName: 'M.runar.py' }).success).toBe(false);
    expect(compile(py('(x & self.m) == self.m'), { fileName: 'M.runar.py' }).success).toBe(true);
  });

  it.each(['solidity', 'move', 'python', 'rust'])('%s.md says to parenthesise', (f) => {
    expect(read(`docs/formats/${f}.md`)).toMatch(/bind looser than comparisons/);
  });
});
