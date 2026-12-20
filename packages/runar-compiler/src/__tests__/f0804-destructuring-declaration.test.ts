import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

// F-0804 (CL-BUG-516): a destructuring variable declaration
// (`const [a, b] = split(x, 2n)`) was lowered through `decl.getName()`, which
// on a binding pattern returns the pattern text, so the AST got one variable
// literally named "[a, b]" and neither `a` nor `b` existed. With the names
// unread the contract compiled with no diagnostic; a read failed late with
// "Undefined variable 'b'". Go, Rust, Python, Ruby, Java and Zig refuse the
// same source at parse (Rust: "Destructuring patterns are not supported in
// variable declarations").
//
// What this proves: the TS tier refuses array and object binding patterns in
// a statement declaration and in a for-loop initialiser, with the Rust
// sentence, located at the pattern; a plain declaration still compiles.
// What it does NOT prove: the other tiers' wording (they refuse, in their
// own words), or anything on chain.

const MSG = 'Destructuring patterns are not supported in variable declarations';

const stmt = (decl: string) => `import { SmartContract, assert, ByteString, split, len } from 'runar-lang';
class D1 extends SmartContract {
  constructor() { super(); }
  public unlock(x: ByteString) { ${decl} assert(len(x) == 4n); }
}
`;

function refusedAt(source: string, line: number, column: number) {
  const r = compile(source, { fileName: 'D1.runar.ts' });
  expect(r.success).toBe(false);
  const hit = r.diagnostics.find((d) => d.severity === 'error' && d.message.includes(MSG));
  expect(hit, JSON.stringify(r.diagnostics.map((d) => d.message))).toBeDefined();
  expect(hit!.loc?.line).toBe(line);
  expect(hit!.loc?.column).toBe(column);
}

describe('F-0804: destructuring declarations are refused at parse', () => {
  it('array pattern in a statement (names unread)', () => {
    refusedAt(stmt('const [a, b] = split(x, 2n);'), 4, 39);
  });
  it('object pattern in a statement', () => {
    refusedAt(stmt('const { a, b } = split(x, 2n);'), 4, 39);
  });
  it('array pattern in a for-loop initialiser', () => {
    const src = `import { SmartContract, assert } from 'runar-lang';
class D4 extends SmartContract {
  constructor() { super(); }
  public unlock(x: bigint) {
    for (let [i] = [0n]; i < 3n; i++) { assert(x > 0n); }
    assert(x > 1n);
  }
}
`;
    refusedAt(src, 5, 13);
  });
  it('control: a plain declaration compiles', () => {
    const r = compile(stmt('const a = split(x, 2n);'), { fileName: 'D1.runar.ts' });
    expect(r.success).toBe(true);
  });
});
