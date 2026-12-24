# frozen_string_literal: true

# X-0014: `None` used as a VALUE in a .runar.py contract is refused with the
# shared text. This tier (like the other six) mapped the name `None` to the
# bigint literal 0, so `fee = None; assert_(paid >= fee)` compiled as
# `paid >= 0` (hex 00a2, identical to `fee = 0`) and `paid == None` as
# `paid == 0`.
#
# What this proves: the Ruby CLI refuses each value-position shape
# (assignment, typed local, argument, return, comparison, class-level property
# initializer) with the shared text at the line of the `None`, and still
# compiles the `-> None` return annotation (the one exemption), True and
# False, and `None` inside comments, a docstring, a bytes literal and an
# identifier. What it does NOT prove: the other tiers, or that the controls'
# bytes match the other tiers (conformance/negatives/x0014-py-none-value-parity.test.ts).

require 'minitest/autorun'
require 'open3'
require 'tmpdir'

class TestX0014PyNoneValue < Minitest::Test
  CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)
  WANT = 'None is not supported: Rúnar has no null value; initialise with an explicit value'

  def py(body, helper: '', props: '', annot: '')
    "from runar import SmartContract, Bigint, ByteString, public, assert_\n\n" \
      "class U(SmartContract):\n" \
      "    t: Bigint\n" \
      "#{props}\n" \
      "    def __init__(self, t: Bigint):\n" \
      "        super().__init__(t)\n" \
      "        self.t = t\n" \
      "#{helper}\n" \
      "    @public\n" \
      "    def verify(self, paid: Bigint, b: ByteString)#{annot}:\n" \
      "#{body}\n"
  end

  def compile(src)
    Dir.mktmpdir('x0014-') do |dir|
      path = File.join(dir, 'U.runar.py')
      File.write(path, src)
      out, err, status = Open3.capture3(RbConfig.ruby, CLI, '--source', path, '--hex')
      [status.exitstatus, out, err]
    end
  end

  def none_line(src)
    src.split("\n").index { |l| l.include?('None') } + 1
  end

  def assert_refused(src)
    code, out, err = compile(src)
    refute_equal 0, code, "compiled to #{out.strip.inspect}"
    err = err.dup.force_encoding('UTF-8')
    assert_includes err, WANT
    assert_match(/U\.runar\.py:#{none_line(src)}:\d+: #{Regexp.escape(WANT)}/, err)
  end

  def assert_compiles(src)
    code, out, err = compile(src)
    assert_equal 0, code, err
    refute_empty out.strip
  end

  def test_none_value_refused
    assert_refused(py("        fee = None\n        assert_(paid >= fee)"))
    assert_refused(py("        fee: Bigint = None\n        assert_(paid >= fee)"))
    assert_refused(py('        assert_(paid >= self.f(None))', helper: "\n    def f(self, x: Bigint) -> Bigint:\n        return x\n"))
    assert_refused(py('        assert_(paid >= self.f())', helper: "\n    def f(self) -> Bigint:\n        return None\n"))
    assert_refused(py('        assert_(paid == None)'))
    assert_refused(py('        assert_(paid >= self.fee)', props: "    fee: Bigint = None\n"))
  end

  def test_controls_compile
    assert_compiles(py('        assert_(paid >= 0)', annot: ' -> None'))
    assert_compiles(py("        self.g(paid)\n        assert_(paid >= 0)", helper: "\n    def g(self, a: Bigint) -> None:\n        assert_(a >= 0)\n"))
    assert_compiles(py("        assert_(True)\n        assert_(not False)\n        fee = 0\n        assert_(paid >= fee)"))
    assert_compiles(py("        \"\"\"None again\"\"\"\n        none_fee = 0  # None\n        assert_(b != b\"None\")\n        assert_(paid >= none_fee)"))
  end
end
