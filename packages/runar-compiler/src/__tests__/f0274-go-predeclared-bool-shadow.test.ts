import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

/**
 * F-0274 (CX-BUG-045) — a .runar.go name is never read as a boolean literal
 * unless it is spelled `true` / `false`, and a binding spelled `true` /
 * `false` is refused.
 *
 * The Go tier recognised the literals after camelCase conversion, so a
 * parameter `True` was read as `true` (a helper `return True` returned the
 * constant) and `False := b` left an empty declaration name. In Go, `true`
 * and `false` are predeclared constants, not keywords, so `true := x` is
 * legal Go; the Go, Python, Zig, Ruby and Java tiers then read every later
 * `true` as the literal, not the binding. The shared rule: a binding spelled
 * `true` / `false` is refused with goPredeclaredShadowMessage; any other
 * spelling (`True`, `False`) is an ordinary name.
 *
 * What this proves (TS reference): each binding form spelled `true` /
 * `false` is refused with the shared sentence, and a helper whose parameter
 * is `True` compiles to the same script as the same helper with the
 * parameter renamed.
 * What it does NOT prove: the other tiers (conformance/negatives/
 * f0274-go-predeclared-bool-shadow-parity.test.ts).
 */

const go = (helper: string, body: string): string => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type B struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}
${helper}
func (c *B) Unlock(a runar.Bigint, b runar.Bool) {
${body}
\trunar.Assert(a == c.K)
}
`;

const MSG = (n: string) =>
  `'${n}' shadows the predeclared constant '${n}'; shadowing true or false is not supported in .runar.go source, rename it`;

const result = (src: string) => compile(src, { fileName: 'B.runar.go', disableConstantFolding: true });
const errorsOf = (src: string) => result(src).diagnostics.filter((d) => d.severity === 'error').map((d) => d.message);

describe('F-0274 .runar.go predeclared true/false', () => {
  const BAD: Array<[string, string, string, string]> = [
    ['parameter true', '\nfunc pick(true runar.Bool) runar.Bool {\n\treturn true\n}\n', '\trunar.Assert(pick(b))', 'true'],
    [':= false', '', '\tfalse := b\n\trunar.Assert(false)', 'false'],
    ['var true', '', '\tvar true runar.Bool = b\n\trunar.Assert(true)', 'true'],
    ['for initializer true', '', '\tfor true := 0; true < 2; true++ {\n\t\trunar.Assert(b)\n\t}', 'true'],
  ];
  for (const [name, helper, body, bound] of BAD) {
    it(`refuses ${name}`, () => {
      expect(errorsOf(go(helper, body))).toContain(MSG(bound));
    });
  }

  it('a parameter named True is an ordinary name', () => {
    const src = go('\nfunc pick(True runar.Bool) runar.Bool {\n\treturn True\n}\n', '\trunar.Assert(pick(b))');
    const control = go('\nfunc pick(x runar.Bool) runar.Bool {\n\treturn x\n}\n', '\trunar.Assert(pick(b))');
    expect(errorsOf(src)).toEqual([]);
    expect(result(src).scriptHex).toBe(result(control).scriptHex);
  });

  it('False := b is an ordinary declaration', () => {
    const src = go('', '\tFalse := b\n\trunar.Assert(False)');
    const control = go('', '\ty := b\n\trunar.Assert(y)');
    expect(errorsOf(src)).toEqual([]);
    expect(result(src).scriptHex).toBe(result(control).scriptHex);
  });
});
