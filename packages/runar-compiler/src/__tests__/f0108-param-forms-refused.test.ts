import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';

// F-0108 / CX-BUG-027: `parseParams` used to read only a parameter's name and
// type annotation, so a default initializer, `?`, `...`, a constructor
// parameter-property modifier or a binding pattern was dropped and the
// parameter emitted as a plain required one. spec/grammar.md §7 allows only
// `Identifier ':' Type`.
//
// Proves: the TS parser refuses each form with an error located AT THE
// PARAMETER (line + 0-based column of the parameter's start), and still parses
// the plain form. Does not prove: other tiers (see
// conformance/runner/__tests__/f0108-ts-param-forms-refused.test.ts) or other
// surface formats.

function src(ctorParams: string, methodParams: string): string {
  return `class C extends SmartContract {
  readonly x: bigint;
  constructor(${ctorParams}) { super(x); this.x = x; }
  public unlock(${methodParams}) { assert(a == this.x); }
}
`;
}

const CTOR_LINE = 3;
const CTOR_COL = '  constructor('.length;
const METHOD_LINE = 4;
const METHOD_COL = '  public unlock('.length;

const CASES: Array<{ label: string; ctor: string; method: string; line: number; col: number; msg: RegExp }> = [
  { label: 'typed default on a public method param', ctor: 'x: bigint', method: 'a: bigint = 5n', line: METHOD_LINE, col: METHOD_COL, msg: /default parameter values are not supported/ },
  { label: 'typed default on a constructor param', ctor: 'x: bigint = 5n', method: 'a: bigint', line: CTOR_LINE, col: CTOR_COL, msg: /default parameter values are not supported/ },
  { label: 'optional param', ctor: 'x: bigint', method: 'a?: bigint', line: METHOD_LINE, col: METHOD_COL, msg: /optional parameters/ },
  { label: 'rest param', ctor: 'x: bigint', method: '...a: bigint', line: METHOD_LINE, col: METHOD_COL, msg: /rest parameters are not supported/ },
  { label: 'object binding pattern', ctor: 'x: bigint', method: '{ a }: bigint', line: METHOD_LINE, col: METHOD_COL, msg: /destructuring/ },
  { label: 'array binding pattern', ctor: 'x: bigint', method: '[a]: bigint', line: METHOD_LINE, col: METHOD_COL, msg: /destructuring/ },
  { label: 'readonly parameter property', ctor: 'readonly x: bigint', method: 'a: bigint', line: CTOR_LINE, col: CTOR_COL, msg: /parameter modifiers \(readonly\)/ },
  { label: '`this: T` parameter', ctor: 'x: bigint', method: 'this: bigint, a: bigint', line: METHOD_LINE, col: METHOD_COL, msg: /'this' parameter is not supported/ },
  { label: 'public parameter property', ctor: 'public x: bigint', method: 'a: bigint', line: CTOR_LINE, col: CTOR_COL, msg: /parameter modifiers \(public\)/ },
];

describe('F-0108: TS parser refuses non-subset parameter forms at the parameter', () => {
  it('CONTROL: plain `name: Type` params parse with no error', () => {
    const r = parse(src('x: bigint', 'a: bigint'), 'C.runar.ts');
    expect(r.errors.filter((e) => e.severity === 'error')).toEqual([]);
    expect(r.contract!.methods[0]!.params.map((p) => p.name)).toEqual(['a']);
  });

  for (const c of CASES) {
    it(`${c.label} is a parse error located at the parameter`, () => {
      const r = parse(src(c.ctor, c.method), 'C.runar.ts');
      const hit = r.errors.find((e) => e.severity === 'error' && c.msg.test(e.message));
      expect(hit, JSON.stringify(r.errors.map((e) => e.message))).toBeDefined();
      expect(hit!.loc).toEqual({ file: 'C.runar.ts', line: c.line, column: c.col });
    });
  }
});
