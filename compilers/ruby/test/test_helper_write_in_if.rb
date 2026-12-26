# frozen_string_literal: true

# An `if` whose arms write properties through a private method they call. The
# frontend left those properties out of the node's results, so stack lowering dropped
# the write and the script accepted a continuation with the old value.
#
# Proves: every case of conformance/negatives/helper-write-in-if-cases.json compiles
# from source, and its `if` nodes have the hand-written results lists. Does not prove
# what the scripts accept (packages/runar-testing/src/__tests__/helper-write-in-if.test.ts
# spends them) or cross-tier agreement (conformance/negatives/helper-write-in-if.test.ts
# does).

require_relative "test_helper"
require "json"
require "tmpdir"
require "runar_compiler/compiler"

class TestHelperWriteInIf < Minitest::Test
  CASES = JSON.parse(
    File.read(File.expand_path("../../../conformance/negatives/helper-write-in-if-cases.json", __dir__))
  )["cases"]

  def lists_in(bindings)
    (bindings || []).flat_map do |b|
      v = b.value
      own = (v.results || []).empty? ? [] : [v.results]
      own + lists_in(v.then) + lists_in(v.else_) + lists_in(v.body)
    end
  end

  def test_corpus_is_not_empty
    assert_operator CASES.length, :>=, 29
  end

  CASES.each do |c|
    define_method("test_#{c['name'].tr('-', '_')}") do
      Dir.mktmpdir do |dir|
        path = File.join(dir, "Two.runar.ts")
        File.write(path, c["source"])
        program = RunarCompiler.compile_source_to_ir(path)
        assert_equal c["results"], program.methods.flat_map { |m| lists_in(m.body) }
        RunarCompiler.compile_from_source(path)
      end
    end
  end
end
