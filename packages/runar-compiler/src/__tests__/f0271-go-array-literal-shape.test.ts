import { describe, it, expect } from 'vitest';
import {
  goArrayLiteralCountMessage, goArrayLiteralElementTypeMessage, goArrayLiteralNestingMessage, parseGoSource,
} from '../passes/01-parse-go.js';

// F-0271: an array composite literal is checked against its declared type.
//
// Pre-fix the parser read the lengths into a variable nothing used and dropped
// the element type, so `[2]runar.Sig{s}` (in Go: s and an empty signature)
// compiled as a one-signature list.
//
// Proves: each mismatch is refused at the literal's `[` with the shared
// sentence, with lengths compared exactly; matching literals keep only their
// elements in the AST. Does not prove: the other tiers
// (conformance/negatives/parser-refusal-parity.test.ts).

const parse = (expr: string) => parseGoSource(`package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
}

func (c *A) Unlock(s runar.Sig, x runar.Bigint) {
\tp := ${expr}
\t_ = p
\trunar.Assert(x > 0)
}
`, 'A.runar.go');

describe('F-0271: a .runar.go array literal matches its type', () => {
  for (const [expr, want] of [
    ['[2]runar.Sig{s}', goArrayLiteralCountMessage('2', 1)],
    ['[1]runar.Sig{s, s}', goArrayLiteralCountMessage('1', 2)],
    ['[2]runar.Sig{}', goArrayLiteralCountMessage('2', 0)],
    ['[010]runar.Bigint{x, x}', goArrayLiteralCountMessage('8', 2)],
    ['[99999999999999999999]runar.Bigint{x}', goArrayLiteralCountMessage('99999999999999999999', 1)],
    ['[2][2]runar.Bigint{{x, x}, {x}}', goArrayLiteralCountMessage('2', 1)],
    ['[2]runar.Bigint{{x}, {x}}', goArrayLiteralNestingMessage],
    ['[2][1]runar.Bigint{x, x}', goArrayLiteralNestingMessage],
    ['[1]runar.Bogus{s}', goArrayLiteralElementTypeMessage('runar.Bogus')],
    ['[1]string{s}', goArrayLiteralElementTypeMessage('string')],
    ['[2]bigint{x, x}', goArrayLiteralElementTypeMessage('bigint')],
    ['[2]runar.int64{x, x}', goArrayLiteralElementTypeMessage('runar.int64')],
    ['[1]{s}', goArrayLiteralElementTypeMessage('')],
  ] as const) {
    it(`refuses ${expr}`, () => {
      expect(parse(expr).errors.map((e) => [e.message, e.loc?.line, e.loc?.column])).toEqual([[want, 10, 6]]);
    });
  }

  for (const [expr, elements] of [
    ['[2]runar.Sig{s, s}', 2],
    ['[0x2]bool{true, false}', 2],
    ['[1]runar.Bigint{\n\t\tx,\n\t}', 1],
    ['[2][1]runar.Bigint{{x}, {x}}', 2],
    ['[2][1]runar.Bigint{[1]runar.Bigint{x}, [1]runar.Bigint{x}}', 2],
  ] as const) {
    it(`accepts ${JSON.stringify(expr)}`, () => {
      const r = parse(expr);
      expect(r.errors).toEqual([]);
      const decl = r.contract!.methods[0]!.body[0]!;
      expect(decl.kind === 'variable_decl' && decl.init.kind === 'array_literal' && decl.init.elements.length).toBe(elements);
    });
  }
});
