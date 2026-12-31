import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';

/**
 * F-0269 — a class member the contract AST has no place for is refused.
 *
 * The parser read properties, constructors and methods through separate
 * getters, so a `static { ... }` block (executable code) or an index signature
 * was neither converted nor diagnosed.
 *
 * Proves: both are refused at the member's own position, and a stray `;` in
 * the class body is still accepted.
 * Does not prove: anything about get/set accessors (F-0255 covers them: a
 * `public` one is refused, others are ignored in all seven tiers), a second
 * constructor, or the other tiers and surfaces.
 */

const src = (extra: string) => `import { SmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';
export class Escrow extends SmartContract {
  readonly a: PubKey;
  constructor(a: PubKey) { super(a); this.a = a; }
${extra}
  public release(sig: Sig) { assert(checkSig(sig, this.a)); }
}
`;

describe('F-0269: unsupported .runar.ts class members', () => {
  for (const [kind, member] of [
    ['static initializer block', '  static { assert(false); }'],
    ['index signature', '  [k: string]: any;'],
  ] as const) {
    it(`refuses a ${kind} at its position`, () => {
      const errors = parse(src(member), 'Escrow.runar.ts').errors.filter((e) => e.severity === 'error');
      expect(errors.map((e) => e.message)).toEqual([
        `unsupported class member: ${kind}. A contract class holds only properties, a constructor and methods`,
      ]);
      expect(errors[0]!.loc).toMatchObject({ line: 6, column: 2 });
    });
  }

  it('accepts a stray semicolon', () => {
    const r = parse(src('  ;'), 'Escrow.runar.ts');
    expect(r.errors.filter((e) => e.severity === 'error')).toEqual([]);
    expect(r.contract!.methods.map((m) => m.name)).toEqual(['release']);
  });
});
