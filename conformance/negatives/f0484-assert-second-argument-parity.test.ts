import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0484: the second argument of `assert` is a message that is not compiled.
 * Every tier type-checked it and dropped it, so `assert(x == y, checkSig(s, p))`
 * compiled to a script without the signature check.
 *
 * Proves: all seven tiers refuse a second argument that is not a string
 * literal, on each surface whose parser passes it on, and the TypeScript
 * surface keeps accepting a string literal, with the same bytes as no message.
 * Does not prove: the `require` of .runar.sol and the `assert!` of .runar.move,
 * which the parsers refuse (parser-refusal-cases.json).
 */
const TIERS = buildSourceTiers();
const WANT = 'assert() message must be a string literal';

const ts = (arg: string) => `import { SmartContract, assert, checkSig, Sig, PubKey } from 'runar-lang';

class C extends SmartContract {
  readonly y: bigint;

  constructor(y: bigint) {
    super(y);
    this.y = y;
  }

  public unlock(x: bigint, s: Sig, p: PubKey) {
    assert(x === this.y${arg});
  }
}
`;

const REFUSE: Array<{ name: string; file: string; src: string; want?: string }> = [
  { name: 'ts checkSig', file: 'C.runar.ts', src: ts(', checkSig(s, p)'), want: WANT },
  { name: 'ts comparison', file: 'C.runar.ts', src: ts(', x > 0n'), want: WANT },
  {
    // The Zig tier's parser refuses any second argument here.
    name: 'sol checkSig',
    file: 'C.runar.sol',
    src: `pragma runar ^0.1.0;

contract C is SmartContract {
    bigint immutable y;

    constructor(bigint _y) {
        y = _y;
    }

    function unlock(bigint x, Sig s, PubKey p) public {
        assert(x == y, checkSig(s, p));
    }
}
`,
  },
  {
    name: 'go CheckSig',
    file: 'C.runar.go',
    want: WANT,
    src: `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type C struct {
	runar.SmartContract
	Y runar.Bigint \`runar:"readonly"\`
}

func (c *C) Unlock(x runar.Bigint, s runar.Sig, p runar.PubKey) {
	runar.Assert(x == c.Y, runar.CheckSig(s, p))
}
`,
  },
  {
    // Four tiers refuse any second argument at the parser.
    name: 'py check_sig',
    file: 'C.runar.py',
    src: `from runar import SmartContract, Bigint, Sig, PubKey, public, assert_, check_sig

class C(SmartContract):
    y: Bigint

    def __init__(self, y: Bigint):
        super().__init__(y)
        self.y = y

    @public
    def unlock(self, x: Bigint, s: Sig, p: PubKey):
        assert_(x == self.y, check_sig(s, p))
`,
  },
  {
    name: 'zig checkSig',
    file: 'C.runar.zig',
    want: WANT,
    src: `const runar = @import("runar");

pub const C = struct {
    pub const Contract = runar.SmartContract;

    y: i64,

    pub fn init(y: i64) C {
        return .{ .y = y };
    }

    pub fn unlock(self: *const C, x: i64, s: runar.Sig, p: runar.PubKey) void {
        runar.assert(x == self.y, runar.checkSig(s, p));
    }
};
`,
  },
  {
    // The Zig tier refuses the two-argument call before the type checker.
    name: 'java checkSig',
    file: 'C.runar.java',
    src: `package contracts;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import static runar.lang.Builtins.*;

class C extends SmartContract {
    @Readonly Bigint y;

    C(Bigint y) {
        super(y);
        this.y = y;
    }

    @Public
    void unlock(Bigint x, Sig s, PubKey p) {
        assertThat(x.eq(this.y), checkSig(s, p));
    }
}
`,
  },
];

let dir = '';
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'f0484-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });
function write(file: string, src: string): string {
  const path = join(mkdtempSync(join(dir, 'c-')), file);
  writeFileSync(path, src);
  return path;
}
const each = (f: (t: Tier) => string): Record<string, string> => Object.fromEntries(TIERS.map((t) => [t.id, f(t)]));

describe('F-0484: the second argument of assert is a string literal, in all seven tiers', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const row of REFUSE) {
    it(`refuses: ${row.name}`, () => {
      const path = write(row.file, row.src);
      const got = each((t) => {
        const j = judge(t, path);
        if (j.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path)}`;
        return j.diag.includes(row.want ?? '') ? 'refused' : `wrong diagnostic: ${j.diag.slice(0, 400)}`;
      });
      expect(got).toEqual(each(() => 'refused'));
    }, 900_000);
  }

  it('accepts a string message and emits the same bytes as without one', () => {
    // Even-length hex text: the Zig tier refuses any other message (fail closed).
    const withMessage = write('C.runar.ts', ts(", 'dead'"));
    const without = write('C.runar.ts', ts(''));
    expect(each((t) => compileHex(t, withMessage))).toEqual(each((t) => compileHex(t, without)));
  }, 900_000);
});
