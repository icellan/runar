# frozen_string_literal: true

# F-0260 -- a local declaration without an initializer is refused, as the TS
# reference refuses it ("Variable 'fee' must have an initializer",
# spec/grammar.md's VariableDeclaration production). This tier used to
# default the local to 0 on .runar.ts (`let fee: bigint;`), .runar.sol
# (`int fee;`) and .runar.py (bare annotation `fee: Bigint`), so
# `assert(paid >= fee)` compiled to `paid >= 0` (hex 00a2690000a0): a guard
# that accepts any non-negative payment.
#
# What this proves: the CLI (`--source --hex`) refuses each shape with a
# non-zero exit and the shared text at the declaration's line, and compiles
# the same contracts written with an initializer (and a .sol contract
# PROPERTY without one). .runar.move and .runar.go are refused at parse here
# already (pinned as controls).
# What it does NOT prove: the other tiers (see
# conformance/negatives/f0260-uninitialised-local-parity.test.ts), or that
# every legal declaration elsewhere is still accepted.
#
# One child process per source: this tier's TS and Ruby parsers share a
# constant namespace (see test_gk005_extension_dispatch.rb).

require 'minitest/autorun'
require 'open3'
require 'tmpdir'

class TestF0260UninitialisedLocal < Minitest::Test
  CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)

  def ts(decl, extra = '')
    "import { SmartContract, assert } from 'runar-lang';\n" \
      "class U extends SmartContract {\n" \
      "  readonly t: bigint;\n" \
      "  constructor(t: bigint) { super(t); this.t = t; }\n" \
      "#{extra}" \
      "  public verify(paid: bigint): void {\n" \
      "    #{decl}\n" \
      "    assert(paid >= fee);\n" \
      "  }\n" \
      "}\n"
  end

  def sol(decl, props = '')
    "pragma runar ^0.1.0;\n" \
      "contract U is SmartContract {\n" \
      "    int immutable t;\n" \
      "#{props}" \
      "    constructor(int _t) { t = _t; }\n" \
      "    function verify(int paid) public {\n" \
      "        #{decl}\n" \
      "        require(paid >= fee);\n" \
      "    }\n" \
      "}\n"
  end

  def py(decl)
    "from runar import SmartContract, Bigint, public, assert_\n\n" \
      "class U(SmartContract):\n" \
      "    t: Bigint\n\n" \
      "    def __init__(self, t: Bigint):\n" \
      "        super().__init__(t)\n" \
      "        self.t = t\n\n" \
      "    @public\n" \
      "    def verify(self, paid: Bigint):\n" \
      "        #{decl}\n" \
      "        assert_(paid >= fee)\n"
  end

  def move(decl)
    "module U {\n" \
      "    use runar::types::{Int};\n" \
      "    struct U { t: Int, }\n" \
      "    public fun verify(contract: &U, paid: Int) {\n" \
      "        #{decl}\n" \
      "        assert!(paid >= fee, 0);\n" \
      "    }\n" \
      "}\n"
  end

  def go(decl)
    "package contract\n\n" \
      "import runar \"github.com/icellan/runar/packages/runar-go\"\n\n" \
      "type U struct {\n" \
      "\trunar.SmartContract\n" \
      "\tT runar.Int `runar:\"readonly\"`\n" \
      "}\n\n" \
      "func (c *U) Verify(paid runar.Int) {\n" \
      "\t#{decl}\n" \
      "\trunar.Assert(paid >= fee)\n" \
      "}\n"
  end

  def compile(ext, src)
    Dir.mktmpdir('f0260-') do |dir|
      path = File.join(dir, "U.runar.#{ext}")
      File.write(path, src)
      out, err, status = Open3.capture3(RbConfig.ruby, CLI, '--source', path, '--hex')
      [status.exitstatus, out, err]
    end
  end

  def assert_refused(ext, src, name, line)
    code, out, err = compile(ext, src)
    refute_equal 0, code, ".#{ext}: compiled to #{out.strip.inspect}"
    want = "Variable '#{name}' must have an initializer"
    assert_includes err, want, ".#{ext}: wrong diagnostic"
    assert_match(/U\.runar\.#{ext}:#{line}:\d+: #{Regexp.escape(want)}/, err, ".#{ext}: diagnostic not at line #{line}")
  end

  def assert_compiles(ext, src)
    code, out, err = compile(ext, src)
    assert_equal 0, code, ".#{ext}: #{err}"
    refute_empty out.strip
  end

  def test_ts_refused
    ['let fee: bigint;', 'let fee;', 'var fee: bigint;', 'const fee: bigint;',
     "let fee: bigint;\n    fee = paid;"].each do |decl|
      assert_refused('ts', ts(decl), 'fee', 6)
    end
    assert_refused('ts', ts("for (let i: bigint; i < 2n; i++) { }\n    const fee = 1n;"), 'i', 6)
    assert_refused('ts', ts('const fee = 1n;', "  private h(): bigint { let k: bigint; return k; }\n"), 'k', 5)
    assert_compiles('ts', ts('let fee: bigint = 0n;'))
  end

  def test_sol_refused
    ['int fee;', "int fee;\n        fee = paid;"].each do |decl|
      assert_refused('sol', sol(decl), 'fee', 6)
    end
    assert_refused('sol', sol("bool ok;\n        int fee = 0;"), 'ok', 6)
    assert_compiles('sol', sol('int fee = 0;'))
  end

  def test_sol_property_without_initializer_stays_legal
    # A mutable property on a stateless contract may be refused for that
    # reason; only the initializer rule is under test here.
    _code, _out, err = compile('sol', sol('int fee = 0;', "    int count;\n"))
    refute_includes err, 'must have an initializer'
  end

  def test_py_refused
    ['fee: Bigint', "fee: Bigint\n        fee = paid", "fee = paid\n        fee: Bigint"].each do |decl|
      code, out, err = compile('py', py(decl))
      refute_equal 0, code, ".py #{decl.inspect}: compiled to #{out.strip.inspect}"
      assert_includes err, "Variable 'fee' must have an initializer"
    end
    assert_compiles('py', py('fee: Bigint = 0'))
  end

  def test_move_and_go_already_refused
    ['let fee: Int;', 'let fee;'].each do |decl|
      refute_equal 0, compile('move', move(decl))[0], ".move #{decl}"
    end
    refute_equal 0, compile('go', go('var fee runar.Int'))[0], '.go var'
    assert_compiles('move', move('let fee: Int = 0;'))
    assert_compiles('go', go('var fee runar.Int = 0'))
  end
end
