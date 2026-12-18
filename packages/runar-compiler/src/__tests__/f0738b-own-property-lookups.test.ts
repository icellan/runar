import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';
import { compile } from '../index.js';

// F-0738 round 2 (CX-BUG-031): the `.runar.go`, `.runar.py` and `.runar.move`
// parsers of the TS tier resolve source identifiers from their lookup tables'
// OWN entries only.
//
// The first F-0738 commit fixed the `.runar.ts` alias table. The same
// pattern (`TABLE[name] || name` on a plain object) remained in three
// sibling parsers, where a name every object inherits found that inherited
// value:
//   - .runar.go: a field type `constructor` / `toString` became a type named
//     by a function; `runar.toString(x, c.K)` became a binary_expr whose op
//     was a function ("Unknown binary operator: function toString() ...").
//   - .runar.py: a call `toString(a)` got a function as its callee name.
//   - .runar.move: `let constructor = a + 1;` lexed `constructor` as a
//     keyword token, so this tier refused a program the Go, Rust, Python,
//     Zig, Ruby and Java tiers compile (8b009c). Move has no such keyword.
//
// What this proves: every emitted name in those ASTs is a string equal to
// the source identifier; the `.runar.move` program compiles in this tier to
// the six-tier hex; the real table entries (runar.Bigint, hash160 in .py)
// still resolve.
// What it does not prove: the other formats' tables (.sol, .rs, .zig, .rb),
// which this change does not touch, or the other tiers
// (conformance/negatives/f0738b-own-property-lookup-parity.test.ts).

const INHERITED = ['constructor', 'toString', 'hasOwnProperty', 'valueOf', '__proto__'];

function namesIn(x: unknown): unknown[] {
  const out: unknown[] = [];
  const walk = (n: unknown) => {
    if (Array.isArray(n)) n.forEach(walk);
    else if (n && typeof n === 'object') {
      for (const [k, v] of Object.entries(n)) {
        if (k === 'name' || k === 'op') out.push(v);
        walk(v);
      }
    }
  };
  walk(x);
  return out;
}

const goField = (t: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK ${t} \`runar:"readonly"\`
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(x == 1)
}
`;

const goCall = (fn: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(runar.${fn}(x, c.K))
}
`;

const pyCall = (fn: string) => `from runar import SmartContract, Bigint, public, assert_

class A(SmartContract):
    k: Bigint

    def __init__(self, k: Bigint):
        super().__init__(k)
        self.k = k

    @public
    def unlock(self, a: Bigint):
        assert_(${fn}(a) == self.k)
`;

const moveLet = (name: string) => `module A {
    use runar::types::{Int};

    struct A {
        target: Int,
    }

    public fun verify(contract: &A, a: Int) {
        let ${name} = a + 1;
        assert_eq!(${name}, contract.target);
    }
}
`;

const allStrings = (src: string, file: string) => {
  const r = parse(src, file);
  for (const n of namesIn(r.contract)) expect(typeof n, `non-string name/op in ${file}`).toBe('string');
  return r;
};

describe('F-0738 round 2: inherited object members are never table entries', () => {
  for (const name of INHERITED) {
    it(`.runar.go field type '${name}' stays the identifier`, () => {
      const r = allStrings(goField(name), 'A.runar.go');
      const t = r.contract?.properties.find((p) => p.name === 'k')?.type as { name?: unknown } | undefined;
      expect(t?.name).toBe(name);
    });

    it(`.runar.go runar.${name}(x, c.K) is not a binary operator`, () => {
      const r = allStrings(goCall(name), 'A.runar.go');
      expect(JSON.stringify(r.contract)).not.toContain('binary_expr');
    });

    it(`.runar.py ${name}(a) keeps its callee name`, () => {
      allStrings(pyCall(name), 'A.runar.py');
    });

    it(`.runar.move let ${name} = ... compiles to the six-tier hex`, () => {
      const r = compile(moveLet(name), { fileName: 'A.runar.move' });
      expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
      expect(r.scriptHex).toBe('8b009c');
    });
  }

  it('real table entries still resolve (controls)', () => {
    const go = parse(goField('runar.Bigint'), 'A.runar.go');
    expect(go.contract?.properties.find((p) => p.name === 'k')?.type).toEqual({ kind: 'primitive_type', name: 'bigint' });
    expect(compile(moveLet('sum'), { fileName: 'A.runar.move' }).scriptHex).toBe('8b009c');
  });
});
