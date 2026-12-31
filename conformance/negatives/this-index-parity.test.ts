import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// `this[0]` — indexing the contract itself.
//
// TypeScript, Go, Rust and Python compiled it: the `this` placeholder is an
// empty byte string, so the emitted OP_SPLIT at position 1 always fails and the
// method can never be spent. Ruby, Java and Zig refused it late, in stack
// lowering.
//
// What this proves: all seven tiers refuse it in the type checker, on all nine
// surfaces, and indexing a FixedArray property still compiles to one script.
// What it does NOT prove: anything about indexing a bigint or a ByteString
// local, which four tiers compile and three refuse.

const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'this-index-')); });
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

const STMT: Record<string, (value: string) => string> = {
  ts: (v) => `assert(${v});`,
  sol: (v) => `require(${v});`,
  move: (v) => `assert!(${v}, 0);`,
  go: (v) => `runar.Assert(${v})`,
  rs: (v) => `assert!(${v});`,
  py: (v) => `assert_(${v})`,
  rb: (v) => `assert ${v}`,
  zig: (v) => `runar.assert(${v});`,
  java: (v) => `assertThat(${v});`,
};
const SENTENCE = "Cannot index a value of type '<this>'";

describe('`this[...]` (seven tiers)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [ext, stmt] of Object.entries(STMT)) {
    it(`.runar.${ext} refuses this[0]`, () => {
      expectRefused(put(ext, SURF[ext]!(stmt('this[0]'))), SENTENCE);
    }, 900_000);
  }

  const counter = (body: string, helpers = '') => `import { StatefulSmartContract, assert } from 'runar-lang';
class P extends StatefulSmartContract {
  count: bigint;
  slots: FixedArray<bigint, 2> = [1n, 2n];
  constructor(count: bigint) { super(count); this.count = count; }
${helpers}
  public go(x: bigint) {
    ${body}
    assert(x === 1n);
  }
}
`;
  const REFUSED: [string, string, string?][] = [
    ['written to a property', 'this.count = this[0];'],
    ['at a runtime index', 'this.count = this[x];'],
    ['bound and never used', 'const y = this[0];'],
    ['through a helper that returns this', 'this.count = this.me()[0];', '  private me() { return this; }'],
    ['in an uncalled helper', '', '  private q() { assert(this[0]); }'],
  ];
  for (const [name, body, helpers] of REFUSED) {
    it(`refuses: ${name}`, () => {
      expectRefused(put('ts', counter(body, helpers)), SENTENCE);
    }, 900_000);
  }

  it('accepts a FixedArray property element', () => {
    expectOneScript(put('ts', counter('this.count = this.slots[0] + this.slots[x];')));
  }, 900_000);
});
