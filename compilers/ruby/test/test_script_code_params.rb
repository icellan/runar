# frozen_string_literal: true

# F-0204 / F-0250: the artifact records which part of the locking script each
# Sig and SigHashPreimage param is checked against.
#
# Proves: the exact JSON text of `scriptCodeParams` (key order included), or
# its absence, for every contract in the `shapes` list of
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
        got = d.key?("scriptCodeParams") ? JSON.generate(d["scriptCodeParams"]) : nil
        shape["scriptCodeParams"].nil? ? assert_nil(got) : assert_equal(shape["scriptCodeParams"], got)
      end
    end
  end
end
