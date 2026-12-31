# frozen_string_literal: true

# F-0204 / F-0250: the artifact records which part of the locking script each
# Sig and SigHashPreimage param is checked against.
#
# Proves: the exact JSON text of `scriptCodeParams` and `scriptCodePaths` (key
# order included), or their absence, for every contract in the `shapes` list of
# conformance/sdk-call/script-code-params.json, whose expectations are written
# by hand.
# Does not prove: what an SDK does with the field.

require_relative "test_helper"
require "json"
require "tmpdir"

class TestScriptCodeParams < Minitest::Test
  VECTOR = File.expand_path("../../../conformance/sdk-call/script-code-params.json", __dir__)

  JSON.parse(File.read(VECTOR)).fetch("shapes").each do |shape|
    define_method("test_#{shape['name']}") do
      Dir.mktmpdir do |dir|
        path = File.join(dir, "C.runar.ts")
        File.write(path, shape["source"])
        d = JSON.parse(RunarCompiler.artifact_to_json(RunarCompiler.compile_from_source(path)))
        %w[scriptCodeParams scriptCodePaths].each do |field|
          got = d.key?(field) ? JSON.generate(d[field]) : nil
          shape[field].nil? ? assert_nil(got, field) : assert_equal(shape[field], got)
        end
      end
    end
  end
end
