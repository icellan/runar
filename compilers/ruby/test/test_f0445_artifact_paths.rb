# frozen_string_literal: true

# F-0445 (CL-BUG-284): the artifact carried the absolute path of the source, in
# sourceMap and in the ANF's sourceLoc. Only the --emit-source-map file was made
# repo-relative.
#
# Proves: the source's directory appears nowhere in the artifact or the
# --emit-ir output, and the source is named relative to the nearest
# pnpm-workspace.yaml, else the nearest package.json or .git, else as typed when
# that stays below the working directory, else by its file name.

require 'fileutils'
require 'open3'
require 'tmpdir'
require_relative 'test_helper'

class TestF0445ArtifactPaths < Minitest::Test
  CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)
  REL = 'examples/ts/stateful-counter/Counter.runar.ts'
  IN_REPO = File.join(File.expand_path('../../..', __dir__), REL)

  IN_DIR = 'contracts/Counter.runar.ts'

  def test_output_carries_no_absolute_source_path
    Dir.mktmpdir do |tmp|
      %w[npm git bare].each do |project|
        FileUtils.mkdir_p(File.join(tmp, project, 'contracts'))
        FileUtils.cp(IN_REPO, File.join(tmp, project, IN_DIR))
      end
      FileUtils.touch(File.join(tmp, 'npm/package.json'))
      FileUtils.mkdir(File.join(tmp, 'git/.git'))
      FileUtils.mkdir(File.join(tmp, 'bare/artifacts'))
      [
        ['npm', IN_REPO, REL],
        ['npm', "#{tmp}/npm/#{IN_DIR}", IN_DIR],
        ['npm', IN_DIR, IN_DIR],
        ['npm/contracts', 'Counter.runar.ts', IN_DIR],
        ['npm', "#{tmp}/git/#{IN_DIR}", IN_DIR],
        ['bare', "#{tmp}/bare/#{IN_DIR}", 'Counter.runar.ts'],
        ['bare', "./#{IN_DIR}", IN_DIR],
        ['bare/artifacts', "../#{IN_DIR}", 'Counter.runar.ts']
      ].each do |cwd, source, want|
        [[], ['--emit-ir']].each do |mode|
          stdout, stderr, status =
            Open3.capture3('ruby', CLI, '--source', source, *mode, chdir: File.join(tmp, cwd))
          label = "#{source} in #{cwd} #{mode}"
          assert status.success?, stderr
          refute stdout.include?(tmp), "#{label}: names #{tmp}"
          refute stdout.include?(File.dirname(IN_REPO)), "#{label}: names the source's directory"
          assert stdout.include?("\"file\": \"#{want}\""), "#{label}: no file #{want}"
          next unless mode.empty?

          assert stdout.include?("\"sourceFile\": \"#{want}\""), "#{label}: no sourceFile #{want}"
        end
      end
    end
  end
end
