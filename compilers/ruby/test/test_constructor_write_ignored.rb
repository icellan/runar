# frozen_string_literal: true

# A constructor write that no compiled contract would carry is refused, and so is
# any statement in a .runar.go / .runar.rs init() other than `property = value`. The
# constructor body is not compiled into the locking script, so `c: bigint = 0n` with
# `this.c = 5n` in the constructor used to deploy 0 without a diagnostic.
#
# What this proves, for this tier: a literal, a conditional write, a parameter write and
# a write in a called method are each refused once, on their own line; a parameter
# assigned over an initializer and a write to a shadowing local are accepted.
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
end
