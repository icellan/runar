import { describe, it, expect } from 'vitest';
import { parseGoSource } from '../passes/01-parse-go.js';

// F-0740 (CX-BUG-038): a `.runar.go` fixed-array length is range-checked
// on its exact value before it becomes a JavaScript number.
//
// Pre-fix the type parser assigned `parseInt(<token>, 10)` straight to
// `length`. The lexer keeps the exact decimal value, but parseInt rounds it:
// `[9007199254740993]runar.Bigint` reached the AST as length
// 9007199254740992, and any oversized length went on to the fixed-array
// expansion, where the TS compiler ran out of memory and aborted. The Go tier
// refuses a length above 2147483647 (F-0277, math.MaxInt32); the TS parser
// now applies the same bound, anchored at the dimension token.
//
// What this proves: lengths of 2^31, beyond 2^53 and beyond 2^64 each get an
// error at the dimension token (line 7, column of the digits) and never
// become a fixed_array_type; 2147483647 itself and a small length still parse
// exactly.
// What it does not prove: the other tiers
// (conformance/negatives/f0740-go-array-length-range-parity.test.ts).

const src = (len: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tB [${len}]runar.Bigint \`runar:"readonly"\`
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(x == 1)
}
`;

describe('F-0740: .runar.go array lengths are range-checked exactly', () => {
  for (const len of ['2147483648', '9007199254740993', '99999999999999999999']) {
    it(`[${len}] is refused at the dimension`, () => {
      const r = parseGoSource(src(len), 'A.runar.go');
      const err = r.errors.find((e) => e.severity === 'error');
      expect(err?.message).toBe(
        `array length ${len} is out of range for a compile-time integer (maximum 2147483647)`,
      );
      expect(err?.loc?.line).toBe(7);
      expect(err?.loc?.column).toBe(4);
      const t = r.contract?.properties.find((p) => p.name === 'b')?.type;
      expect(t?.kind).not.toBe('fixed_array_type');
    });
  }

  for (const [len, n] of [['2147483647', 2147483647], ['3', 3]] as const) {
    it(`[${len}] keeps its exact length (control)`, () => {
      const r = parseGoSource(src(len), 'A.runar.go');
      expect(r.errors.filter((e) => e.severity === 'error')).toEqual([]);
      const t = r.contract?.properties.find((p) => p.name === 'b')?.type;
      expect(t).toEqual({ kind: 'fixed_array_type', element: { kind: 'primitive_type', name: 'bigint' }, length: n });
    });
  }
});
