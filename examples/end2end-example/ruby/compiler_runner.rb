# frozen_string_literal: true

require 'open3'

# Run the native Ruby compiler on a source file and return its stdout (the
# artifact JSON).
#
# stdout and stderr are captured separately so RubyGems/bundler warnings
# printed to stderr cannot corrupt the artifact JSON the caller parses. Both
# streams are included in the error when the compiler fails.
#
# @param abs_path [String] absolute path of the .runar.rb source
# @param compiler_bin [String] path of the compiler entry point
# @return [String] the compiler's stdout
# @raise [RuntimeError] if the compiler exits non-zero
def run_ruby_compiler(abs_path, compiler_bin: nil)
  compiler_bin ||= File.expand_path('../../../compilers/ruby/bin/runar-compiler-ruby', __dir__)
  stdout, stderr, status = Open3.capture3('ruby', compiler_bin, '--source', abs_path)
  unless status&.success?
    raise "Compilation failed for #{abs_path}:\nSTDOUT:\n#{stdout}\nSTDERR:\n#{stderr}"
  end

  stdout
end
