# frozen_string_literal: true

require 'runar'
require 'shellwords'
require_relative 'compiler_runner'

PROJECT_ROOT = File.expand_path('../../..', __dir__).freeze

# Compile a .runar.rb contract through the native Ruby compiler.
#
# @param rel_path [String] path relative to examples/end2end-example/ruby/
# @return [String] compiled artifact JSON
# @raise [RuntimeError] if compilation fails
def compile_contract(rel_path)
  abs_path = File.expand_path(rel_path, __dir__)
  run_ruby_compiler(abs_path)
end
