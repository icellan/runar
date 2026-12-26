# frozen_string_literal: true

# A constructor write that no compiled contract would carry is refused, and so is
# any statement in a .runar.go / .runar.rs init() other than `property = value`. The
# constructor body is not compiled into the locking script, so `c: bigint = 0n` with
# `this.c = 5n` in the constructor used to deploy 0 without a diagnostic.
#
# What this proves, for this tier: a literal, a conditional write, a parameter write and
# a write in a called method are each refused once, on their own line; a parameter
# assigned over an initializer and a write to a shadowing local are accepted.
# An output intrinsic, an assert or a discarded built-in call reached from the constructor, and a second constructor are refused; a
# .runar.sol local that hides a property is accepted.
# What it does not prove: the other tiers, the other surfaces and the compiled bytes
# (conformance/negatives/constructor-write-ignored-parity.test.ts).

require_relative 'test_helper'

class TestConstructorWriteIgnored < Minitest::Test
  SRC = <<~'RUNAR'
    import { StatefulSmartContract, assert } from 'runar-lang';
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
  RUNAR

  REFUSED = <<~'RUNAR'
    this.c = 5n;
        if (k > 3n) { this.c = c; }
        k++;
        this.reset();
  RUNAR

  ACCEPTED = <<~'RUNAR'
    if (k > 3n) {
          let c: bigint = 1n;
          c = 2n;
        }
  RUNAR

  GO = <<~'RUNAR'
    package contract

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
  RUNAR

  RS = <<~'RUNAR'
    use runar::prelude::*;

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
  RUNAR

  INIT = "init() may contain only 'property = value' assignments to declared properties; " \
         "any other statement in it would be ignored"

  def sentence(name)
    "The constructor's write to '#{name}' would be ignored: the constructor body is not compiled " \
      "into the locking script, and only a top-level assignment of a constructor parameter to a " \
      "property sets a value. Give the property a literal initializer, or pass the value as a " \
      "constructor argument."
  end

  def diagnostics(source, file)
    parsed = RunarCompiler.send(:_parse_source, source, file)
    errors = parsed.errors
    errors = RunarCompiler::Frontend.validate(parsed.contract).errors if errors.empty?
    errors.map { |e| [e.loc.line, e.message] }.sort
  end

  def test_ignored_constructor_writes_are_refused
    assert_equal [[9, sentence('c')], [10, sentence('c')], [11, sentence('k')], [12, sentence('c')]],
                 diagnostics(SRC.sub('BODY', REFUSED), 'P.runar.ts')
  end

  def test_honoured_constructor_writes_are_accepted
    assert_empty diagnostics(SRC.sub('BODY', ACCEPTED), 'P.runar.ts')
  end

  def test_other_statements_in_init_are_refused
    assert_equal [[13, INIT], [14, INIT]], diagnostics(GO, 'P.runar.go')
    assert_equal [[12, INIT], [13, INIT]], diagnostics(RS, 'P.runar.rs')
  end

  def test_constructor_outputs_are_refused
    source = SRC.sub('BODY', "this.addOutput(1000n, k, c);\n    this.reset();")
                .sub("private reset(): void { this.c = 5n; }", "private reset(): void { this.addDataOutput(0n, '6a'); }")
    assert_equal [
      [9, "The constructor's call to 'addOutput' would be ignored: the constructor body is not compiled into the locking script, so it cannot add an output. Add the output in a public method."],
      [10, "The constructor's call to 'addDataOutput' would be ignored: the constructor body is not compiled into the locking script, so it cannot add an output. Add the output in a public method."]
    ], diagnostics(source, 'P.runar.ts')
  end

  def test_constructor_asserts_are_refused
    source = SRC.sub('BODY', "assert(k > 0n);\n    this.reset();").sub('this.c = 5n; }', 'assert(this.c > 0n); }')
    message = "The constructor's assert would be ignored: the constructor body is not compiled into the locking script, so it does not check the deployment arguments. Check them before deploying, or assert the condition in a public method."
    assert_equal [[9, message], [10, message]], diagnostics(source, 'P.runar.ts')
  end

  def test_discarded_constructor_calls_are_refused
    source = SRC.sub('BODY', "safediv(1n, k);\n    this.reset();").sub("this.c = 5n; }", "safediv(1n, this.c); }")
    message = "The constructor's call to 'safediv' would be ignored: the constructor body is not compiled into the locking script, so the call checks nothing. Check the deployment arguments before deploying, or make the call in a public method."
    assert_equal [[9, message], [10, message]], diagnostics(source, 'P.runar.ts')
    assert_empty diagnostics(SRC.sub('BODY', 'let half = safediv(k, 2n);'), 'P.runar.ts')
  end

  def test_a_second_constructor_is_refused
    [
      ["sol", "pragma runar ^0.1.0;\ncontract P is SmartContract {\n    int immutable k;\n    int immutable c = 7;\n    constructor(int _k) { k = _k; int c = 1; c = 2; }\n    function m(int x) public { require(x == k + c); }\n}\n", "    constructor(int _k) { k = _k; int c = 1; c = 2; }\n"],
      ["py", "from runar import SmartContract, Bigint, public, assert_\n\nclass P(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def m(self, x: Bigint):\n        assert_(x == self.k)\n", "    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n"],
      ["rb", "require 'runar'\n\nclass P < Runar::SmartContract\n  prop :k, Bigint\n\n  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n  runar_public x: Bigint\n  def m(x)\n    assert x == @k\n  end\nend\n", "  def initialize(k)\n    super(k)\n    @k = k\n  end\n"],
      ["zig", "const runar = @import(\"runar\");\n\npub const P = struct {\n    pub const Contract = runar.SmartContract;\n\n    k: i64,\n\n    pub fn init(k: i64) P { return .{ .k = k }; }\n    pub fn m(self: *const P, x: i64) void { runar.assert(x == self.k); }\n};\n", "    pub fn init(k: i64) P { return .{ .k = k }; }\n"]
    ].each do |ext, source, ctor|
      # The .runar.sol source also writes a local that hides a property.
      assert_empty diagnostics(source, "P.runar.#{ext}")
      errors = RunarCompiler.send(:_parse_source, source.sub(ctor) { ctor * 2 }, "P.runar.#{ext}").errors
      assert_equal 1, errors.length, ext
      assert_includes errors[0].to_s, "duplicate constructor"
    end
  end
end
