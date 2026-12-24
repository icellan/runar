import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';

/**
 * F-0260 — a local declaration without an initializer is refused
 * ("Variable 'fee' must have an initializer", spec/grammar.md's
 * VariableDeclaration production).
 *
 * This tier already refused `let fee: bigint;` on .runar.ts (but not as a
 * for-initializer, which it defaulted to 0) and refuses
 * `int fee;` / `let fee;` on .runar.sol / .runar.move at parse. On .runar.py
 * a bare annotation `fee: Bigint` was compiled as `fee = 0` in this tier and
 * in the other six, so `assert_(paid >= fee)` became `paid >= 0` (hex
 * 00a2690000a0); after a binding it silently re-assigned the local to 0.
 *
 * Proves: the reference text, at the declaration's line, for .ts and .py
 * (bare annotation, before or after a binding); the same contracts with an
 * initializer parse cleanly.
 * Does not prove: the other tiers (conformance/negatives/
 * f0260-uninitialised-local-parity.test.ts drives all seven).
 */

const ts = (decl: string) => `import { SmartContract, assert } from 'runar-lang';
class U extends SmartContract {
  readonly t: bigint;
  constructor(t: bigint) { super(t); this.t = t; }
  public verify(paid: bigint): void {
    ${decl}
    assert(paid >= fee);
  }
}
`;

const py = (decl: string) => `from runar import SmartContract, Bigint, public, assert_

class U(SmartContract):
    t: Bigint

    def __init__(self, t: Bigint):
        super().__init__(t)
        self.t = t

    @public
    def verify(self, paid: Bigint):
        ${decl}
        assert_(paid >= fee)
`;

function refused(src: string, file: string, line: number, name = 'fee'): void {
  const errs = parse(src, file).errors;
  const hit = errs.find((e) => e.message === `Variable '${name}' must have an initializer`);
  expect(hit, JSON.stringify(errs.map((e) => e.message))).toBeDefined();
  expect(hit!.loc?.line).toBe(line);
}

describe('F-0260: uninitialised local declarations', () => {
  it('.runar.ts `let fee: bigint;` is refused', () => refused(ts('let fee: bigint;'), 'U.runar.ts', 6));

  // The for-initializer used to default to 0 here (Rust refused it; Go,
  // Python, Ruby and Java defaulted it too).
  it('.runar.ts `for (let i: bigint; ...)` is refused', () =>
    refused(ts('for (let i: bigint; i < 2n; i++) { }\n    const fee = 1n;'), 'U.runar.ts', 6, 'i'));

  for (const [decl, line] of [
    ['fee: Bigint', 12],
    ['fee: Bigint\n        fee = paid', 12],
    ['fee = paid\n        fee: Bigint', 13],
  ] as const) {
    it(`.runar.py ${JSON.stringify(decl)} is refused`, () => refused(py(decl), 'U.runar.py', line));
  }

  it('the same contracts with an initializer parse cleanly', () => {
    expect(parse(ts('let fee: bigint = 0n;'), 'U.runar.ts').errors).toEqual([]);
    expect(parse(py('fee: Bigint = 0'), 'U.runar.py').errors).toEqual([]);
  });
});
