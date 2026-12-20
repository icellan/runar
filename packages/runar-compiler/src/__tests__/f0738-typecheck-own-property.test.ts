import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

// F-0738 round 3 (CX-BUG-031): the type checker's and the asm encoder's
// lookup tables are read for their OWN entries only.
//
// 03-typecheck.ts read `CONSUMING_FUNCTIONS[funcName]` on a plain object,
// keyed by the called method's name. For a private method named `toString`,
// `valueOf`, `hasOwnProperty` or `__proto__` it found the inherited member,
// which is truthy and not iterable, and the compile died with an internal
// "consumedIndices is not iterable" in every format, while the Go, Rust,
// Python, Ruby and Java tiers compile the program. 01-parse.ts read
// `OPCODES[name]` for an identifier in an `asm({ body: [...] })` array, so
// `constructor` there became a function's source text in the diagnostic.
//
// What this proves: the same contract with the helper named after each
// inherited member compiles, in .runar.ts, .runar.go, .runar.py and
// .runar.move, to the same script as with the helper named `helper`; an asm
// opcode named `constructor` is refused as an unknown opcode, without a
// function's source in the diagnostic.
// What it does not prove: the other tiers
// (conformance/negatives/f0738-typecheck-own-property-parity.test.ts).

const ts = (m: string) => `import { SmartContract, assert } from 'runar-lang';

export class A extends SmartContract {
  readonly k: bigint;

  constructor(k: bigint) {
    super(k);
    this.k = k;
  }

  private ${m}(a: bigint): bigint {
    return a + 1n;
  }

  public unlock(x: bigint) {
    assert(this.${m}(x) === this.k);
  }
}
`;

const go = (m: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) ${m}(a runar.Bigint) runar.Bigint {
\treturn a + 1
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(c.${m}(x) == c.K)
}
`;

const py = (m: string) => `from runar import SmartContract, Bigint, public, assert_

class A(SmartContract):
    k: Bigint

    def __init__(self, k: Bigint):
        super().__init__(k)
        self.k = k

    def ${m}(self, a: Bigint) -> Bigint:
        return a + 1

    @public
    def unlock(self, x: Bigint):
        assert_(self.${m}(x) == self.k)
`;

const move = (m: string) => `module A {
    use runar::types::{Int};

    struct A {
        k: Int,
    }

    fun ${m}(a: Int): Int {
        a + 1
    }

    public fun unlock(contract: &A, x: Int) {
        assert!(${m}(x) == contract.k, 0);
    }
}
`;

const hexOf = (src: string, fileName: string) => {
  const r = compile(src, { fileName });
  expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message), fileName).toEqual([]);
  return r.scriptHex;
};

const FORMATS: Array<[string, (m: string) => string, string[]]> = [
  ['A.runar.ts', ts, ['toString', 'valueOf', 'hasOwnProperty', '__proto__']],
  ['A.runar.go', go, ['toString', 'valueOf', 'hasOwnProperty', '__proto__']],
  ['A.runar.py', py, ['toString', 'valueOf', 'hasOwnProperty', '__proto__']],
  ['A.runar.move', move, ['toString', 'valueOf', 'hasOwnProperty']],
];

describe('F-0738 round 3: a helper named after an inherited member compiles', () => {
  for (const [file, mk, names] of FORMATS) {
    const control = () => hexOf(mk('helper'), file);
    for (const m of names) {
      it(`${file}: a helper named ${m} compiles like one named helper`, () => {
        expect(hexOf(mk(m), file)).toBe(control());
      });
    }
  }

  it('an asm opcode named constructor is an unknown opcode, not a function', () => {
    const src = `import { UnsafeSmartContract, asm } from 'runar-lang';

class Anyone extends UnsafeSmartContract {
  constructor() {
    super();
  }

  public unlock() {
    asm({ body: [OP_1, constructor], in_arity: 0, out_arity: 1 });
  }
}
`;
    const msgs = compile(src, { fileName: 'Anyone.runar.ts' }).diagnostics.map((d) => d.message);
    expect(msgs.some((m) => m.startsWith("Unknown opcode 'constructor'"))).toBe(true);
    expect(msgs.join('\n')).not.toContain('[native code]');
  });
});
