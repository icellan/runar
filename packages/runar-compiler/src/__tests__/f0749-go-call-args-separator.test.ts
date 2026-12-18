import { describe, it, expect } from 'vitest';
import { parseGoSource } from '../passes/01-parse-go.js';

// F-0749 (CX-BUG-060): `.runar.go` call arguments are separated by `,`.
//
// Pre-fix this parser's call loop consumed a `,` after an argument only if
// one was there, so `c.add(x x)` parsed as a two-argument call and compiled
// (767c93009c), as it did in the Rust and Ruby tiers, while Go refuses it
// ("missing ',' in argument list") and so do the Go, Python, Zig and Java
// tiers.
//
// What this proves: adjacent arguments are refused with Go's sentence at the
// second argument (1-based line, 0-based column); a multi-line call whose
// last argument has no trailing comma is refused at the `)`; `c.add(x, x)`,
// the Go trailing-comma spelling `c.add(x, x,)` and a multi-line call with a
// trailing comma parse clean.
// What it does not prove: the other tiers
// (conformance/negatives/f0749-go-call-args-parity.test.ts).

const src = (stmt: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) add(a runar.Bigint, b runar.Bigint) runar.Bigint {
\treturn a + b
}

func (c *A) Unlock(x runar.Bigint) {
\t${stmt}
}
`;

const errorsOf = (stmt: string) =>
  parseGoSource(src(stmt), 'A.runar.go').errors.filter((e) => e.severity === 'error').map((e) => [e.message, e.loc?.line, e.loc?.column]);

describe("F-0749: .runar.go call arguments need ','", () => {
  it('refuses adjacent arguments at the second one', () => {
    expect(errorsOf('runar.Assert(c.add(x x) == c.K)')[0]).toEqual(["missing ',' in argument list", 15, 22]);
  });

  // Round 2 (review): Go inserts a `;` after the last argument when `)` is on
  // a later line, so a multi-line call needs a trailing `,` (gofmt: "missing
  // ',' before newline in argument list"). This parser accepted it.
  it('refuses a multi-line call whose last argument has no trailing comma', () => {
    expect(errorsOf('runar.Assert(c.add(\n\t\tx,\n\t\tx\n\t) == c.K)')[0]).toEqual([
      "missing ',' before newline in argument list",
      18,
      1,
    ]);
  });

  it('accepts c.add(x, x), the trailing-comma spelling and a multi-line call with one (controls)', () => {
    expect(errorsOf('runar.Assert(c.add(x, x) == c.K)')).toEqual([]);
    expect(errorsOf('runar.Assert(c.add(x, x,) == c.K)')).toEqual([]);
    expect(errorsOf('runar.Assert(c.add(\n\t\tx,\n\t\tx,\n\t) == c.K)')).toEqual([]);
  });
});
