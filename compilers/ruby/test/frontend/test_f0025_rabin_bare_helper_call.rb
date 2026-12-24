# frozen_string_literal: true

require_relative "../test_helper"

# F-0025 -- the verifyRabinSig key-provenance rule (F-286) and the key-write
# rule (N-205) must count a private helper called as a bare `check(...)`.
#
# ANF lowering resolves a bare identifier callee that names a private method
# to that method, exactly like `this.check(...)`. The rule collected call
# sites only for the `this.` spellings, so a helper reached once as
# `this.check(..., this.pk)` and once as bare `check(..., n)` with `n` a
# spending-method argument compiled: the spender picks the modulus (`n = 1`,
# `sig = 0` passes on chain) and forges any oracle message.
#
# What this proves: the Ruby tier's validator treats a bare site as a call
# site: the attack shape, its ordering / alias / helper-chain variants and the
# N-205 key-write variant are refused with the shared diagnostics, and a
# helper reached only by bare calls that all pass a property is accepted.
# What it does NOT prove: the other tiers (each has its own F-0025 test; no
# cross-tier fixture exists for this shape), the forged spend itself, or the
# `--ir` path, where both spellings are already the same `method_call` node.
class TestF0025RabinBareHelperCall < Minitest::Test
  MSG = "verifyRabinSig public key (4th argument) must be a contract property or a literal; " \
        "a spender-supplied Rabin modulus lets anyone forge a signature"

  KEY_WRITE_MSG = "verifyRabinSig public key property 'key' may only be assigned a contract property or a literal"

  HELPER = <<~TS
      private check(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
        return verifyRabinSig(m, s, p, k);
      }
  TS

  OUTER = HELPER + <<~TS
      private outer(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
        return check(m, s, p, k);
      }
  TS

  def self.wrap(body, extra_params = "", extra_methods = HELPER)
    <<~TS
      import { SmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig } from 'runar-lang';

      class C extends SmartContract {
        readonly pk: RabinPubKey;
        readonly pk2: RabinPubKey;

        constructor(pk: RabinPubKey, pk2: RabinPubKey) {
          super(pk, pk2);
          this.pk = pk;
          this.pk2 = pk2;
        }

        public settle(msg: ByteString, sig: RabinSig, padding: ByteString#{extra_params}) {
      #{body}
        }
      #{extra_methods}
      }
    TS
  end

  P = ", n: RabinPubKey"

  REFUSED = {
    "reported attack: this.check(prop) plus bare check(param)" =>
      wrap("assert(this.check(msg, sig, padding, this.pk));\nassert(check(msg, sig, padding, n));", P),
    "bare site first" =>
      wrap("assert(check(msg, sig, padding, n));\nassert(this.check(msg, sig, padding, this.pk));", P),
    "only a bare site, fed a parameter" =>
      wrap("assert(check(msg, sig, padding, n));", P),
    "bare site fed a local alias of a parameter" =>
      wrap("const k = n;\nassert(this.check(msg, sig, padding, this.pk));\nassert(check(msg, sig, padding, k));", P),
    "bare site inside a helper chain" =>
      wrap("assert(this.check(msg, sig, padding, this.pk));\nassert(this.outer(msg, sig, padding, n));", P, OUTER),
  }.freeze

  ACCEPTED = {
    "only bare sites, all fed a property" =>
      wrap("assert(check(msg, sig, padding, this.pk));"),
    "this-call and bare call, both fed a property" =>
      wrap("assert(this.check(msg, sig, padding, this.pk));\nassert(check(msg, sig, padding, this.pk2));"),
  }.freeze

  KEY_WRITE = <<~TS
    import { StatefulSmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig } from 'runar-lang';

    class C extends StatefulSmartContract {
      key: RabinPubKey;

      constructor(key: RabinPubKey) {
        super(key);
        this.key = key;
      }

      public settle(msg: ByteString, sig: RabinSig, padding: ByteString) {
        assert(verifyRabinSig(msg, sig, padding, this.key));
      }

      public rotate(n: RabinPubKey) {
        this.setKey(this.key);
        setKey(n);
      }

      private setKey(k: RabinPubKey): void {
        this.key = k;
      }
    }
  TS

  def validation_errors(source)
    parse_result = RunarCompiler.send(:_parse_source, source, "C.runar.ts")
    assert_empty parse_result.errors.map(&:format_message), "unexpected parse errors"
    refute_nil parse_result.contract, "fixture did not parse"
    RunarCompiler.send(:_validate, parse_result.contract).errors.map(&:message)
  end

  REFUSED.each_with_index do |(label, src), i|
    define_method("test_refuses_#{i}_#{label.gsub(/\W+/, '_')}") do
      assert_includes validation_errors(src), MSG, label
    end
  end

  ACCEPTED.each_with_index do |(label, src), i|
    define_method("test_accepts_#{i}_#{label.gsub(/\W+/, '_')}") do
      assert_equal [], validation_errors(src), label
    end
  end

  def test_refuses_key_write_through_a_bare_helper_call
    errs = validation_errors(KEY_WRITE)
    assert errs.any? { |e| e.include?(KEY_WRITE_MSG) }, "expected N-205 key-write refusal, got #{errs.inspect}"
  end
end
