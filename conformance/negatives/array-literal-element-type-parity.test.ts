import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// The element type of an array literal reaches `checkMultiSig`, and every
// other use, through a local bound to it.
//
// Six tiers type an array literal `T[]`. The Zig type checker typed it unknown,
// which every check accepts: `const p = [this]; checkMultiSig([s1], p)`
// compiled with `OP_0` as the public key, and `const p = [x]` used the number
// `x` as a key or a signature.
//
// What this proves: all seven tiers refuse a `<this>` or bigint element in
// either argument, through a local and written directly, on each surface that
// can express it, and the correct form beside it compiles to one script.
// Go-DSL uses the sized literal, the only one the Zig Go parser reads. The
// Solidity and Java surfaces have no array-typed local, so only the direct
// form is covered there.
//
// The Zig rows need compilers/zig/zig-out/bin/runar-zig built from this source
// (CI pins Zig 0.16.0).

const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'array-elem-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });
function put(ext: string, text: string): string {
  const p = join(mkdtempSync(join(dir, `c${n++}-`)), `P.runar.${ext}`);
  writeFileSync(p, text);
  return p;
}
const all = <T>(v: T) => Object.fromEntries(TIERS.map((t) => [t.id, v]));

/** All seven refuse, each naming `sentence`. */
function expectRefused(file: string, sentence: string): void {
  const verdicts = Object.fromEntries(TIERS.map((t) => {
    const r = judge(t, file);
    if (r.verdict !== 'rejected') return [t.id, 'ACCEPTED'];
    return [t.id, r.diag.includes(sentence) ? 'refused' : `refused without "${sentence}": ${r.diag.slice(-300)}`];
  }));
  expect(verdicts).toEqual(all('refused'));
}

function expectOneScript(file: string): void {
  const hexes = Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, file)]));
  expect(hexes).toEqual(all(hexes['ts']!));
}

const SURF: Record<string, (body: string) => string> = {
  ts: (b) => `import { SmartContract, assert, checkMultiSig, PubKey, Sig } from 'runar-lang';
class P extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  public go(s1: Sig, x: bigint) {
    ${b}
  }
}
`,
  sol: (b) => `pragma runar ^0.1.0;
contract P is SmartContract {
    PubKey immutable pk;
    constructor(PubKey _pk) { pk = _pk; }
    function go(Sig s1, int x) public {
        ${b}
    }
}
`,
  move: (b) => `module P {
    use runar::types::{Bigint, PubKey, Sig};
    resource struct P { pk: PubKey, }
    public fun go(contract: &P, s1: Sig, x: Bigint) {
        ${b}
    }
}
`,
  go: (b) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
	runar.SmartContract
	Pk runar.PubKey \`runar:"readonly"\`
}

func (c *P) Go(s1 runar.Sig, x runar.Bigint) {
	${b}
}
`,
  rs: (b) => `use runar::prelude::*;
#[runar::contract]
pub struct P {
    #[readonly]
    pub pk: PubKey,
}

impl P {

    pub fn go(&self, s1: &Sig, x: Bigint) {
        ${b}
    }
}
`,
  py: (b) => `from runar import SmartContract, PubKey, Sig, Bigint, public, assert_, check_multi_sig


class P(SmartContract):
    pk: PubKey

    def __init__(self, pk: PubKey):
        super().__init__(pk)
        self.pk = pk

    @public
    def go(self, s1: Sig, x: Bigint):
        ${b}
`,
  rb: (b) => `require 'runar'

class P < Runar::SmartContract
  prop :pk, PubKey

  def initialize(pk)
    super(pk)
    @pk = pk
  end

  runar_public s1: Sig, x: Bigint
  def go(s1, x)
    ${b}
  end
end
`,
  zig: (b) => `const runar = @import("runar");

pub const P = struct {
    pub const Contract = runar.SmartContract;

    pk: runar.PubKey,

    pub fn init(pk: runar.PubKey) P {
        return .{ .pk = pk };
    }

    pub fn go(self: *const P, s1: runar.Sig, x: i64) void {
        ${b}
    }
};
`,
  java: (b) => `package runar.examples;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import runar.lang.types.Bigint;
import static runar.lang.Builtins.checkMultiSig;
import static runar.lang.Builtins.assertThat;

class P extends SmartContract {
    @Readonly PubKey pk;

    P(PubKey pk) {
        super(pk);
        this.pk = pk;
    }

    @Public
    void go(Sig s1, Bigint x) {
        ${b}
    }
}
`,
};

interface Surface {
  ext: string;
  pk: string;
  /** `const name = [el]`, or null where the surface has no array local. */
  local: ((name: string, el: string, type: 'Sig' | 'PubKey') => string) | null;
  /** A one-element array written at the call. */
  direct: (el: string, type: 'Sig' | 'PubKey') => string;
  check: (sigs: string, pks: string) => string;
}

const brackets = (el: string) => `[${el}]`;
const SURFACES: Surface[] = [
  { ext: 'ts', pk: 'this.pk', local: (n, e) => `const ${n} = [${e}];`, direct: brackets, check: (s, p) => `assert(checkMultiSig(${s}, ${p}));` },
  { ext: 'sol', pk: 'this.pk', local: null, direct: brackets, check: (s, p) => `require(checkMultiSig(${s}, ${p}));` },
  { ext: 'move', pk: 'contract.pk', local: (n, e) => `let ${n} = [${e}];`, direct: brackets, check: (s, p) => `assert!(check_multi_sig(${s}, ${p}), 0);` },
  { ext: 'go', pk: 'c.Pk', local: (n, e, t) => `${n} := [1]runar.${t}{${e}}`, direct: (e, t) => `[1]runar.${t}{${e}}`, check: (s, p) => `runar.Assert(runar.CheckMultiSig(${s}, ${p}))` },
  { ext: 'rs', pk: 'self.pk', local: (n, e) => `let ${n} = [${e}];`, direct: brackets, check: (s, p) => `assert!(check_multi_sig(${s}, ${p}));` },
  { ext: 'py', pk: 'self.pk', local: (n, e) => `${n} = [${e}]`, direct: brackets, check: (s, p) => `assert_(check_multi_sig(${s}, ${p}))` },
  { ext: 'rb', pk: '@pk', local: (n, e) => `${n} = [${e}]`, direct: brackets, check: (s, p) => `assert check_multi_sig(${s}, ${p})` },
  { ext: 'zig', pk: 'self.pk', local: (n, e) => `const ${n} = .{${e}};`, direct: (e) => `.{${e}}`, check: (s, p) => `runar.assert(runar.checkMultiSig(${s}, ${p}));` },
  { ext: 'java', pk: 'this.pk', local: null, direct: (e, t) => `new ${t}[]{${e}}`, check: (s, p) => `assertThat(checkMultiSig(${s}, ${p}));` },
];

/** [element, the type the diagnostic gives the array] */
const BAD: [string, string][] = [['this', '<this>[]'], ['x', 'bigint[]']];

const sentence = (arg: 1 | 2, got: string) =>
  `rgument ${arg} of checkMultiSig(): expected '${arg === 1 ? 'Sig' : 'PubKey'}[]', got '${got}'`;

describe('element type of an array literal (seven tiers)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const s of SURFACES) {
    const sep = s.ext === 'rb' ? '\n    ' : '\n        ';
    const source = (...lines: string[]) => SURF[s.ext]!(lines.join(sep));
    const forms: [string, (sig: string, pk: string) => string][] = [
      ['direct', (sig, pk) => source(s.check(s.direct(sig, 'Sig'), s.direct(pk, 'PubKey')))],
    ];
    if (s.local) {
      const local = s.local;
      forms.push(['through a local', (sig, pk) =>
        source(local('t', sig, 'Sig'), local('p', pk, 'PubKey'), s.check('t', 'p'))]);
    }
    for (const [form, build] of forms) {
      it(`.runar.${s.ext} ${form}: accepts the signature and the key`, () => {
        expectOneScript(put(s.ext, build('s1', s.pk)));
      }, 900_000);
      for (const [el, got] of BAD) {
        it(`.runar.${s.ext} ${form}: refuses ${el} as a public key`, () => {
          expectRefused(put(s.ext, build('s1', el)), sentence(2, got));
        }, 900_000);
        it(`.runar.${s.ext} ${form}: refuses ${el} as a signature`, () => {
          expectRefused(put(s.ext, build(el, s.pk)), sentence(1, got));
        }, 900_000);
      }
    }
  }
});

const ts = (body: string, helpers = '') => `import { SmartContract, assert, checkMultiSig, PubKey, Sig } from 'runar-lang';
class P extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
${helpers}
  public go(s1: Sig, x: bigint) {
    ${body}
  }
}
`;
const check = 'assert(checkMultiSig([s1], p));';

describe('an array literal local elsewhere (seven tiers)', () => {
  const REFUSED: [string, string, string, string?][] = [
    ['through an alias', `const p = [x]; const q = p; assert(checkMultiSig([s1], q));`, "got 'bigint[]'"],
    ['reassigned to bigint', `let p = [this.pk]; p = [x]; ${check}`, "'bigint[]' is not assignable to type 'PubKey[]'"],
    ['reassigned to this', `let p = [this.pk]; p = [this]; ${check}`, "'<this>[]' is not assignable to type 'PubKey[]'"],
    ['assigned to a bigint', `const p = [x]; const y: bigint = p; assert(y === x);`, "'bigint[]' is not assignable to type 'bigint'"],
    ['nested, mismatched', `const p = [[1n], this]; assert(x === 1n);`, "'<this>'"],
    ['in an uncalled helper', `assert(x === 1n);`, "got '<this>[]'", `  private q(s: Sig) { const p = [this]; assert(checkMultiSig([s], p)); }`],
  ];
  for (const [name, body, text, helpers] of REFUSED) {
    it(`refuses: ${name}`, () => {
      expectRefused(put('ts', ts(body, helpers)), text);
    }, 900_000);
  }

  const ACCEPTED: [string, string][] = [
    ['alias of keys', `const p = [this.pk]; const q = p; assert(checkMultiSig([s1], q));`],
    ['reassigned to keys', `let p = [this.pk]; p = [this.pk]; ${check}`],
    ['empty array, then assigned', `let p = []; p = [x]; assert(x === 1n);`],
    ['assigned, then emptied', `let p = [x]; p = []; assert(x === 1n);`],
    ['deeply nested', `const p = [[[[[[[[[x]]]]]]]]]; assert(x === 1n);`],
    ['reassigned in an if arm', `let p = [x]; if (x > 0n) { p = [1n]; } assert(x === 1n);`],
  ];
  for (const [name, body] of ACCEPTED) {
    it(`accepts: ${name}`, () => {
      expectOneScript(put('ts', ts(body)));
    }, 900_000);
  }
});

// A declared `FixedArray` return carries its element type too. The Zig type
// checker kept only "a FixedArray", so `[this, this]` returned as two public
// keys compiled to two `OP_0` keys. `.runar.go`, `.sol` and `.move` are not
// here: their Zig parsers drop a declared array return type. `.runar.zig`
// cannot return an array from a helper in the Zig tier.
const RETURNS: Record<'ts' | 'py' | 'rs', (value: (key: string) => string, use: 'key' | 'unused') => string> = {
  ts: (value, use) => ts(
    use === 'key' ? `const p = this.k(x); ${check}` : `const p = this.k(x); assert(x === 1n);`,
    `  private k(n: bigint): FixedArray<PubKey, 2> { return ${value('this.pk')}; }`,
  ).replace('PubKey, Sig }', 'PubKey, Sig, FixedArray }'),
  py: (value, use) => SURF['py']!(
    use === 'key' ? `p = self.k(x)\n        assert_(check_multi_sig([s1], p))` : `p = self.k(x)\n        assert_(x == 1)`,
  ).replace('Bigint, public', 'Bigint, FixedArray, public').replace(
    '    @public',
    `    def k(self, n: Bigint) -> FixedArray[PubKey, 2]:\n        return ${value('self.pk')}\n\n    @public`,
  ),
  rs: (value, use) => SURF['rs']!(
    use === 'key' ? `let p = self.k(x);\n        assert!(check_multi_sig([s1], p));` : `let p = self.k(x);\n        assert!(x == 1);`,
  ).replace(
    '    pub fn go',
    `    fn k(&self, n: Bigint) -> [PubKey; 2] {\n        ${value('self.pk')}\n    }\n\n    pub fn go`,
  ),
};

/** Stack lowering's refusal of a method that uses the array a helper returned. */
const returnedArray = (method: string, helper: string) =>
  `method '${method}' uses the array that private method '${helper}' returns, but the elements of a returned array ` +
  'are not known at compile time: build the array in the method that uses it';

/** [returned array, the type the diagnostic gives it] */
const BAD_RETURNS: [(key: string) => string, string, string][] = [
  ['[this, this]', '<this>[]'],
  ['[n, n]', 'bigint[]'],
  ['[[KEY], [KEY]]', 'PubKey[][]'],
].map(([text, got]) => [(key: string) => text!.replaceAll('KEY', key), got!, text!]);

describe('element type of a declared FixedArray return (seven tiers)', () => {
  for (const ext of ['ts', 'py', 'rs'] as const) {
    // Reaching stack lowering shows that the type check passed. A returned array
    // cannot be read there: see multisig-array-local-parity.test.ts.
    it(`.runar.${ext}: type-checks two keys`, () => {
      expectRefused(put(ext, RETURNS[ext]((k) => `[${k}, ${k}]`, 'key')), returnedArray('go', 'k'));
    }, 900_000);
    for (const [value, got, name] of BAD_RETURNS) {
      for (const use of ['key', 'unused'] as const) {
        it(`.runar.${ext}: refuses ${name} returned as two keys (result ${use})`, () => {
          expectRefused(
            put(ext, RETURNS[ext](value, use)),
            `Method 'k' returns '${got}', which is not assignable to its declared return type 'PubKey[]'`,
          );
        }, 900_000);
      }
    }
  }
});

// `let p = []` types `p` as an array of unknown elements, which `checkMultiSig`
// accepts. The array assigned to it later decides the element type, so
// `p = [this]` compiled to an `OP_0` key in all seven tiers. An empty array is
// still a legal initial value. `.runar.go` (the Zig parser reads only sized
// literals), `.sol` and `.java` have no empty array local.
const EMPTY: Record<string, (assign: (el: string) => string) => string> = {
  ts: (a) => SURF['ts']!(`let p = [];\n        ${a('p = [EL];')}\n        ${check}`),
  py: (a) => SURF['py']!(`p = []\n        ${a('p = [EL]')}\n        assert_(check_multi_sig([s1], p))`),
  rb: (a) => SURF['rb']!(`p = []\n    ${a('p = [EL]')}\n    assert check_multi_sig([s1], p)`),
  rs: (a) => SURF['rs']!(`let mut p = [];\n        ${a('p = [EL];')}\n        assert!(check_multi_sig([s1], p));`),
  move: (a) => SURF['move']!(`let mut p = [];\n        ${a('p = [EL];')}\n        assert!(check_multi_sig([s1], p), 0);`),
  zig: (a) => SURF['zig']!(`var p = .{};\n        ${a('p = .{EL};')}\n        runar.assert(runar.checkMultiSig(.{s1}, p));`),
};
const KEY: Record<string, string> = { ts: 'this.pk', py: 'self.pk', rb: '@pk', rs: 'self.pk', move: 'contract.pk', zig: 'self.pk' };

describe('element type of an array assigned to an empty local (seven tiers)', () => {
  for (const [ext, build] of Object.entries(EMPTY)) {
    const assigned = (el: string) => build((line) => line.replace('EL', el));
    it(`.runar.${ext}: accepts a key`, () => {
      expectOneScript(put(ext, assigned(KEY[ext]!)));
    }, 900_000);
    for (const [el, got] of BAD) {
      it(`.runar.${ext}: refuses ${el} as a public key`, () => {
        expectRefused(put(ext, assigned(el)), sentence(2, got));
      }, 900_000);
    }
  }

  const REFUSED: [string, string, string, string?][] = [
    ['from a helper returning this', `let p = []; p = this.k(); ${check}`, "got '<this>[]'", `  private k() { return [this, this]; }`],
    ['assigned in an if arm', `let p = []; if (x > 0n) { p = [x]; } ${check}`, "got 'bigint[]'"],
    ['assigned in a loop', `let p = []; for (let i = 0n; i < 2n; i++) { p = [x]; } ${check}`, "got 'bigint[]'"],
    ['copied to a second empty local', `let q = []; let p = []; p = [x]; q = p; assert(checkMultiSig([s1], q));`, "got 'bigint[]'"],
    ['reassigned to another type', `let p = []; p = [x]; p = [this.pk]; ${check}`, "'PubKey[]' is not assignable to type 'bigint[]'"],
  ];
  for (const [name, body, text, helpers] of REFUSED) {
    it(`refuses: ${name}`, () => {
      expectRefused(put('ts', ts(body, helpers)), text);
    }, 900_000);
  }
});

// Typing the local where it is assigned is not enough in a loop: a use earlier
// in the body, in the text, sees what the previous iteration assigned.
const loop = (body: string) => `for (let i = 0n; i < 2n; i++) { ${body} }`;
const checkQ = 'assert(checkMultiSig([s1], q));';

describe('a loop that reads an empty local before assigning it (seven tiers)', () => {
  const REFUSED: [string, string, string][] = [
    ['copied, then this', `let p = []; let q = []; ${loop('q = p; p = [this];')} ${checkQ}`, "got '<this>[]'"],
    ['copied, then bigint', `let p = []; let q = []; ${loop('q = p; p = [x];')} ${checkQ}`, "got 'bigint[]'"],
    ['copied through two locals', `let p = []; let r = []; let q = []; ${loop('q = r; r = p; p = [x];')} ${checkQ}`, "got 'bigint[]'"],
    ['copied in the other if arm', `let p = []; let q = []; ${loop('if (i === 1n) { q = p; } else { p = [this]; }')} ${checkQ}`, "got '<this>[]'"],
    ['copied in an inner loop', `let p = []; let q = []; ${loop('for (let j = 0n; j < 2n; j++) { q = p; } p = [x];')} ${checkQ}`, "got 'bigint[]'"],
  ];
  for (const [name, body, text] of REFUSED) {
    it(`refuses: ${name}`, () => {
      expectRefused(put('ts', ts(body)), text);
    }, 900_000);
  }

  it('accepts: the same copy of a key, with locals that start with a key', () => {
    expectOneScript(put('ts', ts(`let p = [this.pk]; let q = [this.pk]; ${loop('q = p; p = [this.pk];')} ${checkQ}`)));
  }, 900_000);

  // `q` holds no key after the first lap and one after the second. The number of
  // elements is fixed at compile time, so ANF lowering refuses the assignment
  // (multisig-array-local-parity.test.ts, `EmptyStart`). That it gets there shows
  // that the type check passed.
  it('type-checks: the same copy of a key, with locals that start empty', () => {
    expectRefused(
      put('ts', ts(`let p = []; let q = []; ${loop('q = p; p = [this.pk];')} ${checkQ}`)),
      "Array local 'p' has 0 element(s) before a conditional or loop that assigns it 1: the number of elements must be " +
        'the same on every path',
    );
  }, 900_000);
});

// The re-check that types such a local must not repeat per loop: nested loops
// re-checked each on their own take 2^depth passes. 2^100 does not finish.
describe('100 nested loops around an empty local (seven tiers)', () => {
  const nested = (innermost: string) => {
    let body = innermost;
    for (let i = 99; i >= 0; i--) body = `for (let i${i} = 0n; i${i} < 1n; i${i}++) { ${body} }`;
    return ts(`let p = []; let q = []; ${body} ${checkQ}`);
  };

  /** Each tier answers within the bound; a compiler start-up is well under it. */
  function expectInTime(file: string, verdict: 'accepted' | 'rejected'): void {
    const got = Object.fromEntries(TIERS.map((t) => {
      const start = Date.now();
      const r = judge(t, file);
      const ms = Date.now() - start;
      return [t.id, ms < 30_000 ? r.verdict : `${r.verdict} after ${ms} ms`];
    }));
    expect(got).toEqual(all(verdict));
  }

  it('never assigned', () => {
    // 0-of-N multisig: refused at stack lowering, after the type check.
    expectInTime(put('ts', nested('q = p;')), 'rejected');
  }, 900_000);

  it('assigned in the innermost body, after the use', () => {
    expectInTime(put('ts', nested('q = p; p = [x];')), 'rejected');
  }, 900_000);

  it('assigned a key', () => {
    expectInTime(put('ts', nested('p = [this.pk]; q = p;')), 'accepted');
  }, 900_000);
});

// What a pass learns is keyed by declaration. A declaration stops being an
// empty array once an earlier local is typed, which must not renumber the rest.
describe('several empty locals feeding each other (seven tiers)', () => {
  const keys = 'r = [this.pk]; assert(checkMultiSig([s1], r));';
  const ACCEPTED: [string, string, string?][] = [
    ['a copy between them', `let p = []; let q = p; let r = []; q = [x]; p = [x]; ${keys}`],
    ['a const copy between them', `let p = []; const q = p; let r = []; p = [x]; ${keys}`],
  ];
  for (const [name, body, helpers] of ACCEPTED) {
    it(`accepts: ${name}`, () => {
      expectOneScript(put('ts', ts(body, helpers)));
    }, 900_000);
  }

  // Stack lowering cannot place these two; reaching it shows the type check
  // passed.
  const LOWERING: [string, string, string, string?][] = [
    ['a ternary between them', `let p = []; let q = x > 0n ? p : p; let r = []; q = [x]; p = [x]; ${keys}`, 'is not on the stack'],
    ['a helper result between them', `let p = []; let q = this.e(); let r = []; q = [x]; p = [x]; ${keys}`, returnedArray('go', 'e'), '  private e() { return []; }'],
  ];
  for (const [name, body, text, helpers] of LOWERING) {
    it(`type-checks: ${name}`, () => {
      expectRefused(put('ts', ts(body, helpers)), text);
    }, 900_000);
  }
});

// Each pass over a method types the locals assigned before they are read, so a
// chain of copies written backwards costs a pass per link. The passes are
// capped: without the cap, a few thousand such locals take minutes.
describe('a backward chain of empty locals (seven tiers)', () => {
  const chain = (k: number) => {
    const decls = Array.from({ length: k + 1 }, (_, i) => `let a${i} = [];`).join(' ');
    const copies = Array.from({ length: k }, (_, i) => `a${k - i} = a${k - i - 1};`).join(' ');
    return ts(`${decls} ${copies} a0 = [this.pk]; assert(checkMultiSig([s1], a0));`);
  };
  const TOO_MANY = "Method 'go': too many empty arrays are copied before they are assigned";

  it('accepts a short one', () => {
    expectOneScript(put('ts', chain(14)));
  }, 900_000);

  it('refuses one longer than the cap', () => {
    expectRefused(put('ts', chain(15)), TOO_MANY);
  }, 900_000);

  it('refuses a long one without taking quadratic time', () => {
    const file = put('ts', chain(1000));
    for (const t of TIERS) {
      const start = Date.now();
      const r = judge(t, file);
      expect([t.id, r.verdict, r.diag.includes(TOO_MANY)]).toEqual([t.id, 'rejected', true]);
      expect(Date.now() - start).toBeLessThan(30_000);
    }
  }, 900_000);
});

// A helper with no declared return type is typed from what it returns. A pass
// that is thrown away must take the types it collected with it: a leftover
// `<unknown>[]` beside the final type unifies to `<unknown>`, which every
// parameter accepts.
describe('inferred return type of a helper that needs a second pass (seven tiers)', () => {
  const H = `  private h() { let p = []; let q = p; p = [1n]; return q; }`;

  it('refuses its result as a bigint argument', () => {
    expectRefused(
      put('ts', ts('assert(this.w(this.h()) === x);', `${H}\n  private w(a: bigint) { return 1n; }`)),
      "expected 'bigint', got 'bigint[]'",
    );
  }, 900_000);

  it('refuses its result as a public key array', () => {
    expectRefused(put('ts', ts('assert(checkMultiSig([s1], this.h()));', H)), "got 'bigint[]'");
  }, 900_000);
});
