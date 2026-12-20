# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"

# F-0810 (CX-BUG-139): parse-only and full compilation handle a failed source
# read the same way.
#
# +parse_and_validate_only+ did its own +File.read+, so a missing file raised
# +Errno::ENOENT+ there while full compilation and source-to-IR (which use the
# shared +_read_file+) raised +CompilationError+ with a "reading source file"
# prefix.
#
# What this proves: the parse-only entry point raises +CompilationError+ with
# the shared "reading source file" diagnostic for a missing file and for a
# directory, exactly as +compile_from_source+ does. What it does NOT prove:
# other tiers, or the CLI's output (which rescues both classes).
class TestF0810ParseOnlyReadError < Minitest::Test
  def assert_read_error(path)
    parse_err = assert_raises(RunarCompiler::CompilationError) do
      RunarCompiler.parse_and_validate_only(path)
    end
    assert_match(/\Areading source file: /, parse_err.message)
    full_err = assert_raises(RunarCompiler::CompilationError) do
      RunarCompiler.compile_from_source(path)
    end
    assert_equal full_err.message, parse_err.message
  end

  def test_missing_file_is_a_compilation_error
    Dir.mktmpdir do |dir|
      assert_read_error(File.join(dir, "Missing.runar.ts"))
    end
  end

  def test_directory_is_a_compilation_error
    Dir.mktmpdir do |dir|
      sub = File.join(dir, "Dir.runar.ts")
      Dir.mkdir(sub)
      assert_read_error(sub)
    end
  end
end
