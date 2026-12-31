# frozen_string_literal: true

# F-0290: a property's initial value past 2^53 - 1 was written as a bare JSON
# number, in the artifact (+anf.properties+ and +stateFields+) and by
# +--emit-ir+. A reader that parses numbers as doubles, the TS SDK included,
# rounds it.
#
# Proves: compiling the source of the shared vector
# conformance/negatives/f0290-initial-value-shapes.json writes each initial
# value as recorded there, from the source, from the IR this compiler writes,
# and from the older IR that has the integers as bare numbers. Does not prove
# how an SDK reads them.

require 'json'
require 'open3'
require 'tmpdir'
require_relative 'test_helper'

class TestF0290InitialValue < Minitest::Test
  VECTOR = File.expand_path('../../../conformance/negatives/f0290-initial-value-shapes.json', __dir__)
  CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)

  # The JSON text of every initialValue; an array stays an array.
  def texts(fields)
    text = ->(v) { v.is_a?(Array) ? v.map(&text) : JSON.generate(v) }
    fields.map { |f| text.call(f['initialValue']) }
  end

  def run_cli(*args)
    out, err, status = Open3.capture3('ruby', CLI, *args, '--disable-constant-folding')
    assert status.success?, err
    out
  end

  def check(expected, artifact_json)
    artifact = JSON.parse(artifact_json)
    assert_equal expected['properties'], texts(artifact['anf']['properties'])
    assert_equal expected['stateFields'], texts(artifact['stateFields'])
    artifact['script']
  end

  def test_initial_values_past_2p53_are_quoted
    cases = JSON.parse(File.read(VECTOR))['cases']
    refute_empty cases
    cases.each do |c|
      Dir.mktmpdir do |dir|
        source = File.join(dir, "#{c['name']}.runar.ts")
        File.write(source, c['source'])
        script = check(c, run_cli('--source', source))

        ir = run_cli('--source', source, '--emit-ir')
        assert_equal c['properties'], texts(JSON.parse(ir)['properties'])

        bare = ir.gsub(/"initialValue": "(-?\d+)n"/, '"initialValue": \1')
        refute_equal ir, bare
        [ir, bare].each_with_index do |text, i|
          path = File.join(dir, "#{i}.ir.json")
          File.write(path, text)
          assert_equal script, check(c, run_cli('--ir', path))
        end
      end
    end
  end
end
