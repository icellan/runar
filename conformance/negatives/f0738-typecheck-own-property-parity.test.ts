import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0738 round 3 (CX-BUG-031) — a private helper named after an inherited
// object member (`toString`, `valueOf`, `hasOwnProperty`, `__proto__`)
// compiles in every tier, to the script of the same helper named `helper`.
//
// The defect (TypeScript tier only). 03-typecheck.ts read
// `CONSUMING_FUNCTIONS[funcName]` on a plain object; for such a name it found
// the inherited member and the compile died with "consumedIndices is not
// iterable", in .runar.ts, .runar.go, .runar.py and .runar.move, while the Go,
// Rust, Python, Ruby and Java tiers compiled the program. The table is now
// read with Object.hasOwn. The same fix in 01-parse.ts keeps an asm opcode
// named `constructor` an unknown opcode instead of a function's source text.
//
// What this proves, per tier, fold ON and fold OFF: each renamed helper
// compiles to the hex of the `helper` control, and the control compiles to
// one hex across the seven tiers; the asm opcode `constructor` is refused by
// every tier and no diagnostic contains "[native code]".
// What it does NOT prove: the other formats (.sol, .rs, .zig, .rb, .java)
// with these names. The Go tier also compiles a .runar.ts PROPERTY named
// `constructor` that the other five refuse; that is a separate, pre-existing
// item (logged in the F-0738 report), not pinned here.
//
// Locally the Zig row runs whatever compilers/zig/zig-out/bin/runar-zig was
// last built; the Zig source is unchanged by this item.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0738c-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, file: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, file);
  writeFileSync(path, text);
  return path;
}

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

const FORMATS: Array<[string, (m: string) => string, string[]]> = [
  ['A.runar.ts', ts, ['toString', 'valueOf', 'hasOwnProperty', '__proto__']],
  ['A.runar.go', go, ['toString', 'valueOf', 'hasOwnProperty', '__proto__']],
  ['A.runar.py', py, ['toString', 'valueOf', 'hasOwnProperty', '__proto__']],
  ['A.runar.move', move, ['toString', 'valueOf', 'hasOwnProperty']],
];

describe('F-0738 round 3: helpers named after inherited members, every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [file, mk, names] of FORMATS) {
    it(`${file}: helpers named ${names.join(', ')} compile like helper, one hex across tiers`, () => {
      const control = write(mk('helper'), file);
      for (const off of [false, true]) {
        const want = TIERS.map((tier) => compileHex(off ? foldOff(tier) : tier, control));
        expect(new Set(want).size, `control, fold ${off ? 'off' : 'on'}: ${want.join(' ')}`).toBe(1);
        for (const m of names) {
          const path = write(mk(m), file);
          const got: Record<string, string> = {};
          for (const tier of TIERS) {
            const t = off ? foldOff(tier) : tier;
            const r = judge(t, path);
            got[tier.id] = r.verdict === 'accepted' ? (compileHex(t, path) === want[0] ? 'same' : `differs: ${compileHex(t, path)}`) : `refused: ${r.diag.slice(-200)}`;
          }
          expect(got, `${m}, fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
        }
      }
    }, 1_800_000);
  }

  it('an asm opcode named constructor is refused, never as a function', () => {
    const path = write(`import { UnsafeSmartContract, asm } from 'runar-lang';

class Anyone extends UnsafeSmartContract {
  constructor() {
    super();
  }

  public unlock() {
    asm({ body: [OP_1, constructor], in_arity: 0, out_arity: 1 });
  }
}
`, 'Anyone.runar.ts');
    const got: Record<string, string> = {};
    const expected: Record<string, string> = {};
    for (const tier of TIERS) {
      for (const off of [false, true]) {
        const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
        expected[key] = 'rejected';
        const t = off ? foldOff(tier) : tier;
        const r = judge(t, path);
        got[key] = r.verdict !== 'rejected'
          ? `ACCEPTED: ${compileHex(t, path)}`
          : CRASH_RE.test(r.diag) ? `CRASHED: ${r.diag.slice(0, 200)}`
          : r.diag.includes('[native code]') ? `NATIVE FUNCTION NAMED: ${r.diag.slice(0, 200)}` : 'rejected';
      }
    }
    expect(got).toEqual(expected);
  }, 900_000);
});
