# frozen_string_literal: true

# F-0445 (CL-BUG-284): the artifact carried the absolute path of the source, in
# sourceMap and in the ANF's sourceLoc. Only the --emit-source-map file was made
# repo-relative.
#
# Proves: the directory of a source outside the repository appears nowhere in
# the artifact, and a source inside it is named by its repo-relative path.

require 'fileutils'
require 'open3'
require 'tmpdir'
require_relative 'test_helper'

class TestF0445ArtifactPaths < Minitest::Test
  CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)
  REL = 'examples/ts/stateful-counter/Counter.runar.ts'
  IN_REPO = File.join(File.expand_path('../../..', __dir__), REL)

  def assert_paths(source, want)
    stdout, stderr, status = Open3.capture3('ruby', CLI, '--source', source)
    assert status.success?, stderr
    refute_includes stdout, File.dirname(source)
    assert_includes stdout, "\"sourceFile\": \"#{want}\""
    assert_includes stdout, "\"file\": \"#{want}\""
  end

  def test_source_outside_the_repository_is_named_by_its_file_name
    Dir.mktmpdir do |dir|
      source = File.join(dir, 'Counter.runar.ts')
      FileUtils.cp(IN_REPO, source)
      assert_paths(source, 'Counter.runar.ts')
    end
  end

  def test_source_inside_the_repository_is_named_by_its_relative_path
    assert_paths(IN_REPO, REL)
  end
end
