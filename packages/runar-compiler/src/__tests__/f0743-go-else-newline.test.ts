import { describe, it, expect } from 'vitest';
import { parseGoSource, goElseNewlineMessage } from '../passes/01-parse-go.js';

// F-0743 (CX-BUG-042): in `.runar.go`, an `else` that starts on a later line
// than the closing `}` of its `if` block is a syntax error, as in Go.
//
// Go inserts a semicolon after a `}` that ends a line, so `}\n else {` is an
// if statement followed by a stray `else` ("expected statement, found
// 'else'"). Pre-fix this lexer dropped line breaks and the if parser attached
// the `else` to the preceding `if`, compiling a conditional the Go toolchain
// rejects (and the Go tier refuses).
//
// What this proves: `else {` and `else if` on the line after `}` (also after
// a trailing line comment) are refused with the shared sentence at the
// `else` keyword (1-based line, 0-based column); `} else {` on one line is
// unchanged.
// What it does not prove: the other tiers
// (conformance/negatives/f0743-go-else-newline-parity.test.ts).

const src = (between: string, tail = 'else {\n\t\ty = x + 1\n\t}') => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) Unlock(x runar.Bigint) {
\ty := x
\tif x > 5 {
\t\ty = x - 1
\t}${between}${tail}
\trunar.Assert(y == c.K)
}
`;

const errorsOf = (s: string) =>
  parseGoSource(s, 'A.runar.go').errors.filter((e) => e.severity === 'error').map((e) => [e.message, e.loc?.line, e.loc?.column]);

describe('F-0743: a .runar.go else on a later line is a syntax error', () => {
  it('uses the shared sentence every tier emits verbatim', () => {
    expect(goElseNewlineMessage()).toBe(
      "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source " +
        "(Go ends the if statement at a line break or ';')",
    );
  });

  it('refuses else { on the next line', () => {
    expect(errorsOf(src('\n\t'))).toEqual([[goElseNewlineMessage(), 15, 1]]);
  });

  it('refuses else if on the next line', () => {
    expect(errorsOf(src('\n\t', 'else if x > 2 {\n\t\ty = x + 1\n\t}'))).toEqual([[goElseNewlineMessage(), 15, 1]]);
  });

  it('refuses else after a trailing line comment', () => {
    expect(errorsOf(src(' // done\n\t'))).toEqual([[goElseNewlineMessage(), 15, 1]]);
  });

  it('accepts } else { on one line (control)', () => {
    expect(errorsOf(src(' '))).toEqual([]);
  });
});
