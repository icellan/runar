# frozen_string_literal: true

# F-0254 -- on .runar.py and .runar.rb a source-level +this+ is an ordinary
# name. This tier folded +this.x+ into the contract property there, so it
# compiled +this.count = v+ and +this.arr[1]+ while other tiers refused them.
#
# What this proves: each such write and element use is refused by the CLI, and
# a scalar read keeps the control's script.
# What it does NOT prove: the other tiers (see
# conformance/negatives/f0254-bare-this-target-parity.test.ts).
#
# One child process per source: this tier's TS and Ruby parsers share a
# constant namespace (see test_gk005_extension_dispatch.rb).

require 'minitest/autorun'
require 'open3'
require 'tmpdir'

class TestF0254BareThisTarget < Minitest::Test
  CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)
  SENTENCE = 'Invalid assignment target: only a local variable'

  RB = <<~'SRC'
    require 'runar'

    class P < Runar::StatefulSmartContract
      prop :count, Bigint
      prop :arr, FixedArray[Bigint, 3], default: [0, 0, 0]

      def initialize(count)
        super(count)
        @count = count
      end

      runar_public
      def go
        STMT
      end
    end
  SRC

  PY = <<~'SRC'
    from runar import StatefulSmartContract, Bigint, FixedArray, public


    class P(StatefulSmartContract):
        count: Bigint
        arr: FixedArray[Bigint, 3] = [0, 0, 0]

        def __init__(self, count: Bigint):
            super().__init__(count)
            self.count = count

        @public
        def go(self):
            STMT
  SRC

  SURFACES = [['P.runar.rb', RB, '@'], ['P.runar.py', PY, 'self.']].freeze

  def compile(file, wrap, stmt)
    Dir.mktmpdir('f0254') do |dir|
      path = File.join(dir, file)
      File.write(path, wrap.sub('STMT') { stmt })
      out, err, status = Open3.capture3('ruby', CLI, '--source', path, '--hex')
      return [status.success?, out.strip, err]
    end
  end

  SURFACES.each do |file, wrap, recv|
    define_method("test_refuses_writes_#{file}") do
      ["this.count = #{recv}count + 1", 'this.count += 1'].each do |stmt|
        ok, _, err = compile(file, wrap, stmt)
        refute ok, "#{stmt} compiled"
        assert_includes err, SENTENCE
      end
    end

    define_method("test_refuses_element_uses_#{file}") do
      ['this.arr[1] = 5', "#{recv}count = this.arr[1]"].each do |stmt|
        ok, hex, err = compile(file, wrap, stmt.sub('this.', recv))
        assert ok, "control refused: #{err}"
        refute_empty hex
        ok, = compile(file, wrap, stmt)
        refute ok, "#{stmt} compiled"
      end
    end

    define_method("test_scalar_read_keeps_the_control_script_#{file}") do
      ok, control, err = compile(file, wrap, "#{recv}count = #{recv}count + 1")
      assert ok, err
      _, hex, = compile(file, wrap, "#{recv}count = this.count + 1")
      assert_equal control, hex
    end
  end
end
