import { describe, it, expect } from 'vitest';
import { parseGoSource } from '../passes/01-parse-go.js';
import { UNTERMINATED_BLOCK_COMMENT } from '../errors.js';

// F-0741 (CX-BUG-040): a `.runar.go` block comment left open at end of file
// is an error at its opening `/*`, as in Go ("comment not terminated").
//
// Pre-fix the comment scanner stopped at EOF and the lexer carried on with no
// diagnostic, so a complete contract followed by an unclosed `/*` compiled
// (009c) in this tier and in the Python, Zig, Ruby and Java tiers, while the
// Go and Rust tiers refused it.
//
// What this proves: an unclosed comment after a complete contract, on its own
// line or as the last two bytes of the file, is refused with the shared
// sentence at the line and 0-based column of `/*`; a closed comment at the
// same place, and a `/* a /* b */` comment (Go comments do not nest), parse
// with no error.
// What it does not prove: the other tiers
// (conformance/negatives/f0741-go-unterminated-block-comment-parity.test.ts).

const BASE = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(x == c.K)
}
`;

const errorsOf = (src: string) => parseGoSource(src, 'A.runar.go').errors.filter((e) => e.severity === 'error');

describe('F-0741: an unclosed .runar.go block comment is an error', () => {
  it('refuses an unclosed comment on its own line after the contract', () => {
    const errs = errorsOf(`${BASE}\n  /* never closed\n`);
    expect(errs.map((e) => [e.message, e.loc?.line, e.loc?.column])).toEqual([[UNTERMINATED_BLOCK_COMMENT, 14, 2]]);
  });

  it('refuses a bare /* as the last two bytes of the file', () => {
    const errs = errorsOf(`${BASE}/*`);
    expect(errs.map((e) => [e.message, e.loc?.line, e.loc?.column])).toEqual([[UNTERMINATED_BLOCK_COMMENT, 13, 0]]);
  });

  it('accepts a closed comment and a non-nesting one (controls)', () => {
    expect(errorsOf(`${BASE}\n/* closed */\n`)).toEqual([]);
    expect(errorsOf(`${BASE}\n/* a /* b */\n`)).toEqual([]);
  });
});
