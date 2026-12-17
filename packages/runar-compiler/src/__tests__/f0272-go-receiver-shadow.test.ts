import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

/**
 * F-0272 (CX-BUG-039) — a .runar.go binding that shadows the method receiver
 * is refused at the binding.
 *
 * The Go-surface parser keeps one receiver-name set for the whole method and
 * rewrote every `<receiver>.X` selector into a contract `property_access`.
 * A local declared inside a branch with the receiver's name therefore lost
 * its identity: `c := a + 1; runar.Assert(c.K == 2)` compiled to
 * `assert(this.k == 2)`. The comparison is on the Rúnar (camelCase) name, so
 * a local spelled `C` was rewritten the same way.
 *
 * The rule (the same in all seven tiers): a parameter, `var`, `:=` or `for`
 * initializer binding whose camelCase name equals the receiver's is refused
 * with goReceiverShadowMessage. Real Go refuses a parameter or a top-level
 * body binding with the receiver's name, and the subset has no value whose
 * selector is meaningful, so only nested shadowing (valid Go) is newly
 * refused.
 *
 * What this proves: every binding form that can spell the receiver is
 * refused in the TS reference, so no selector on such a binding becomes an
 * undiagnosed property_access; the same contract with the binding renamed
 * still compiles.
 * What it does NOT prove: the other tiers (conformance/negatives/
 * f0272-go-receiver-shadow-parity.test.ts covers them).
 */

const go = (sig: string, body: string): string => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type Shadow struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *Shadow) Unlock(${sig}) {
${body}
\trunar.Assert(c.K == a)
}
`;

const MSG = (name: string) =>
  `'${name}' shadows the method receiver 'c' (names are compared after camelCase conversion); ` +
  'shadowing the receiver is not supported in .runar.go source, rename it';

const errorsOf = (src: string): string[] =>
  compile(src, { fileName: 'Shadow.runar.go', disableConstantFolding: true })
    .diagnostics.filter((d) => d.severity === 'error')
    .map((d) => d.message);

describe('F-0272 .runar.go receiver shadowing', () => {
  const BAD: Array<[string, string, string, string]> = [
    ['branch-local := with a selector (audit shape)', 'a runar.Bigint', '\tif a > 0 {\n\t\tc := a + 1\n\t\trunar.Assert(c.K == 2)\n\t}', 'c'],
    ['branch-local := without a selector', 'a runar.Bigint', '\tif a > 0 {\n\t\tc := a + 1\n\t\trunar.Assert(c == 2)\n\t}', 'c'],
    ['case-folded := (C)', 'a runar.Bigint', '\tif a > 0 {\n\t\tC := a + 1\n\t\trunar.Assert(C.K == 2)\n\t}', 'C'],
    ['branch-local var', 'a runar.Bigint', '\tif a > 0 {\n\t\tvar c runar.Bigint = a\n\t\trunar.Assert(c.K == 2)\n\t}', 'c'],
    ['for initializer', 'a runar.Bigint', '\tfor c := 0; c < 2; c++ {\n\t\trunar.Assert(c.K == a)\n\t}', 'c'],
    ['parameter spelled C', 'a runar.Bigint, C runar.Bigint', '\trunar.Assert(C.K == 2)', 'C'],
  ];
  for (const [name, sig, body, bound] of BAD) {
    it(`refuses ${name}`, () => {
      expect(errorsOf(go(sig, body))).toContain(MSG(bound));
    });
  }

  it('control: the same shapes with the binding renamed raise no shadow diagnostic', () => {
    const src = go('a runar.Bigint', '\tif a > 0 {\n\t\tx := a + 1\n\t\trunar.Assert(x == 2)\n\t}');
    expect(errorsOf(src)).toEqual([]);
  });
});
