/**
 * A constructor write that no compiled contract would carry is refused, and so is
 * any statement in a .runar.go / .runar.rs init() other than `property = value`. The
 * constructor body is not compiled into the locking script, so `c: bigint = 0n` with
 * `this.c = 5n` in the constructor used to deploy 0 without a diagnostic.
 *
 * What this proves, for this tier: a literal, a conditional write, a parameter write and
 * a write in a called method are each refused once, on their own line; a parameter
 * assigned over an initializer and a write to a shadowing local are accepted.
 * An output intrinsic, an assert or a discarded built-in call reached from the constructor, and a second constructor are refused; a
 * .runar.sol local that hides a property is accepted.
 * What it does not prove: the other tiers, the other surfaces and the compiled bytes
 * (conformance/negatives/constructor-write-ignored-parity.test.ts).
 */
import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';
import { validate } from '../passes/02-validate.js';

const SRC = `import { StatefulSmartContract, assert } from 'runar-lang';
class P extends StatefulSmartContract {
  k: bigint;
  c: bigint = 0n;
  constructor(k: bigint, c: bigint) {
    super(k, c);
    this.k = k;
    this.c = c;
    BODY
  }
  private reset(): void { this.c = 5n; }
  public u(x: bigint) {
    assert(x > 0n);
    this.c = x;
    this.k = x;
  }
}
`;
const REFUSED = `this.c = 5n;
    if (k > 3n) { this.c = c; }
    k++;
    this.reset();`;
const ACCEPTED = `if (k > 3n) {
      let c: bigint = 1n;
      c = 2n;
    }`;

const GO = `package contract

import "github.com/icellan/runar/packages/runar-go"

type P struct {
	runar.StatefulSmartContract
	C runar.Int
	K runar.Int
}

func (c *P) init() {
	c.C = 0
	if true { c.K = 5 }
	c.Cc = 5
}

func (c *P) U(x runar.Int) {
	c.C = x
	c.K = x
}
`;

const RS = `use runar::prelude::*;

#[runar::stateful_contract]
pub struct P {
    pub c: Bigint,
    pub k: Bigint,
}

impl P {
    fn init(&mut self) {
        self.c = 0;
        if true { self.k = 5; }
        self.cc = 5;
    }

    pub fn u(&mut self, x: Bigint) {
        self.c = x;
        self.k = x;
    }
}
`;

const sentence = (name: string) =>
  `The constructor's write to '${name}' would be ignored: the constructor body is not compiled into the locking script, ` +
  'and only a top-level assignment of a constructor parameter to a property sets a value. ' +
  'Give the property a literal initializer, or pass the value as a constructor argument.';
const INIT =
  "init() may contain only 'property = value' assignments to declared properties; any other statement in it would be ignored";

function diagnostics(source: string, fileName: string): [number | undefined, string][] {
  const parsed = parse(source, fileName);
  const all = [...parsed.errors, ...(parsed.contract && parsed.errors.length === 0 ? validate(parsed.contract).errors : [])];
  return all.map((e): [number | undefined, string] => [e.loc?.line, e.message]).sort((a, b) => (a[0] ?? 0) - (b[0] ?? 0));
}

describe('ignored constructor writes', () => {
  it('are refused on their own line', () => {
    expect(diagnostics(SRC.replace('BODY', REFUSED), 'P.runar.ts')).toEqual([
      [9, sentence('c')],
      [10, sentence('c')],
      [11, sentence('k')],
      [12, sentence('c')],
    ]);
  });

  it('do not include a parameter over an initializer or a shadowing local', () => {
    expect(diagnostics(SRC.replace('BODY', ACCEPTED), 'P.runar.ts')).toEqual([]);
  });

  it('include an output intrinsic, also in a called method', () => {
    const source = SRC.replace('BODY', "this.addOutput(1000n, k, c);\n    this.reset();").replace(
      "private reset(): void { this.c = 5n; }",
      "private reset(): void { this.addDataOutput(0n, '6a'); }",
    );
    expect(diagnostics(source, 'P.runar.ts')).toEqual([
      [9, "The constructor's call to 'addOutput' would be ignored: the constructor body is not compiled into the locking script, so it cannot add an output. Add the output in a public method."],
      [10, "The constructor's call to 'addDataOutput' would be ignored: the constructor body is not compiled into the locking script, so it cannot add an output. Add the output in a public method."],
    ]);
  });

  it('include an assert, also in a called method', () => {
    const source = SRC.replace('BODY', 'assert(k > 0n);\n    this.reset();').replace('this.c = 5n; }', 'assert(this.c > 0n); }');
    const message = "The constructor's assert would be ignored: the constructor body is not compiled into the locking script, so it does not check the deployment arguments. Check them before deploying, or assert the condition in a public method.";
    expect(diagnostics(source, 'P.runar.ts')).toEqual([[9, message], [10, message]]);
  });

  it('include a discarded built-in call, also in a called method', () => {
    const source = SRC.replace('BODY', "safediv(1n, k);\n    this.reset();").replace("this.c = 5n; }", "safediv(1n, this.c); }");
    const message = "The constructor's call to 'safediv' would be ignored: the constructor body is not compiled into the locking script, so the call checks nothing. Check the deployment arguments before deploying, or make the call in a public method.";
    expect(diagnostics(source, 'P.runar.ts')).toEqual([[9, message], [10, message]]);
    expect(diagnostics(SRC.replace('BODY', 'let half = safediv(k, 2n);'), 'P.runar.ts')).toEqual([]);
  });

  it('do not include a .runar.sol local that hides a property; a second constructor is refused', () => {
    expect(diagnostics("pragma runar ^0.1.0;\ncontract P is SmartContract {\n    int immutable k;\n    int immutable c = 7;\n    constructor(int _k) { k = _k; int c = 1; c = 2; }\n    function m(int x) public { require(x == k + c); }\n}\n", 'P.runar.sol')).toEqual([]);
    expect(diagnostics("pragma runar ^0.1.0;\ncontract P is SmartContract {\n    int immutable k;\n    int immutable c = 7;\n    constructor(int _k) { k = _k; int c = 1; c = 2; }\n    constructor(int _k) { k = _k; int c = 1; c = 2; }\n    function m(int x) public { require(x == k + c); }\n}\n", 'P.runar.sol').map((d) => d[1])).toEqual(['duplicate constructor']);
    expect(diagnostics("from runar import SmartContract, Bigint, public, assert_\n\nclass P(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def m(self, x: Bigint):\n        assert_(x == self.k)\n", 'P.runar.py')).toEqual([]);
    expect(diagnostics("from runar import SmartContract, Bigint, public, assert_\n\nclass P(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def m(self, x: Bigint):\n        assert_(x == self.k)\n", 'P.runar.py').map((d) => d[1])).toEqual(['duplicate constructor']);
    expect(diagnostics("require 'runar'\n\nclass P < Runar::SmartContract\n  prop :k, Bigint\n\n  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n  runar_public x: Bigint\n  def m(x)\n    assert x == @k\n  end\nend\n", 'P.runar.rb')).toEqual([]);
    expect(diagnostics("require 'runar'\n\nclass P < Runar::SmartContract\n  prop :k, Bigint\n\n  def initialize(k)\n    super(k)\n    @k = k\n  end\n  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n  runar_public x: Bigint\n  def m(x)\n    assert x == @k\n  end\nend\n", 'P.runar.rb').map((d) => d[1])).toEqual(['duplicate constructor']);
    expect(diagnostics("const runar = @import(\"runar\");\n\npub const P = struct {\n    pub const Contract = runar.SmartContract;\n\n    k: i64,\n\n    pub fn init(k: i64) P { return .{ .k = k }; }\n    pub fn m(self: *const P, x: i64) void { runar.assert(x == self.k); }\n};\n", 'P.runar.zig')).toEqual([]);
    expect(diagnostics("const runar = @import(\"runar\");\n\npub const P = struct {\n    pub const Contract = runar.SmartContract;\n\n    k: i64,\n\n    pub fn init(k: i64) P { return .{ .k = k }; }\n    pub fn init(k: i64) P { return .{ .k = k }; }\n    pub fn m(self: *const P, x: i64) void { runar.assert(x == self.k); }\n};\n", 'P.runar.zig').map((d) => d[1])).toEqual(['duplicate constructor']);
  });

  it('cover init() on .runar.go and .runar.rs', () => {
    expect(diagnostics(GO, 'P.runar.go')).toEqual([[13, INIT], [14, INIT]]);
    expect(diagnostics(RS, 'P.runar.rs')).toEqual([[12, INIT], [13, INIT]]);
  });
});
