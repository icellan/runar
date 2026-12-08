# frozen_string_literal: true

# X-0008 -- VT, FF, NEL (U+0085), U+2028 and U+2029 are refused anywhere in a
# source of every format (.runar.py and .runar.go included), by the library
# dispatcher (+_parse_source+) and by every per-format entry, before any
# tokenizer runs, with the diagnostic every tier shares:
#
#   line separator U+XXXX at line N, column M is not allowed in a source file
#
# Line = 1 + the LFs before it; column = 1 + the UTF-8 bytes since the last LF.
# Before the fix, P2PKH with "<hash160 assert>  // c<SEP><checkSig assert>"
# compiled to a9008777 (no signature check) in this tier for every format and
# separator.
#
# What this proves: for the nine P2PKH examples x five separators x {after a
# comment, after a statement, at EOF, as first char}, the dispatcher refuses
# with the shared diagnostic at the right position; each direct entry
# (Frontend.parse_ts ... parse_java, parse_go, parse_python, each required
# standalone as in N-136) refuses the comment shape and returns no contract;
# the first offending character wins (a lone CR first keeps its X-0007
# message; .go/.py still allow a lone CR); the LF copies still parse.
# What it does NOT prove: end-to-end compiles or the other tiers (see
# conformance/negatives/x0008-line-separator-parity.test.ts).
#
# One child process per format (or per direct entry): this tier's TS and Ruby
# parsers share a constant namespace (see test_gk005_extension_dispatch.rb).

require 'json'
require 'open3'
require 'tmpdir'
require_relative 'test_helper'

class X0008LineSeparatorTest < Minitest::Test
  DIR = File.expand_path('..', __dir__)
  REPO = File.expand_path('../../..', __dir__)
  SEPS = ["\u2028", "\u2029", "\u0085", "\v", "\f"].freeze

  ENTRIES = [
    %w[parser_ts parse_ts ts/p2pkh/P2PKH.runar.ts //],
    %w[parser_sol parse_sol sol/p2pkh/P2PKH.runar.sol //],
    %w[parser_move parse_move move/p2pkh/P2PKH.runar.move //],
    %w[parser_rust parse_rust rust/p2pkh/P2PKH.runar.rs //],
    %w[parser_zig parse_zig zig/p2pkh/P2PKH.runar.zig //],
    %w[parser_ruby parse_ruby ruby/p2pkh/P2PKH.runar.rb #],
    %w[parser_java parse_java java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java //],
    %w[parser_go parse_go go/p2pkh/P2PKH.runar.go //],
    %w[parser_python parse_python python/p2pkh/P2PKH.runar.py #],
  ].freeze

  def msg(cp, line, col)
    format('line separator U+%04X at line %d, column %d is not allowed in a source file', cp, line, col)
  end

  def cr_msg(line, col)
    "lone carriage return (\\r not followed by \\n) at line #{line}, column #{col} " \
      'is not allowed in a source file; use \\n or \\r\\n line endings'
  end

  # [name, source, line, column] for the four shapes of +raw+ with +sep+.
  def shapes(raw, cm, sep)
    lines = raw.split("\n", -1)
    hi = lines.index { |l| l =~ /hash160\(/i && l =~ /assert|require/i }
    ci = (hi + 1...lines.size).find { |i| lines[i] =~ /check_?sig\(/i }
    raise 'example layout changed' unless raw.end_with?("\n")

    head = lines[0..hi].join("\n")
    tail = lines[ci..].join("\n")
    [
      ['after a comment', "#{head}  #{cm} c#{sep}#{tail}", hi + 1, lines[hi].bytesize + "  #{cm} c".bytesize + 1],
      ['after a statement', "#{head}#{sep}#{tail}", hi + 1, lines[hi].bytesize + 1],
      ['at EOF', raw + sep, lines.size, 1],
      ['as first char', sep + raw, 1, 1],
    ]
  end

  # Runs +call+ (Ruby source using SRC and NAME) once per [src, name] in a
  # single child; returns, per case, CONTRACT/NONE then ERR:<message> lines.
  def run_child(requires, call, cases)
    Dir.mktmpdir do |d|
      path = File.join(d, 'cases.json')
      File.binwrite(path, JSON.generate(cases))
      script = <<~RUBY
        require 'json'
        require_relative #{requires.inspect}
        JSON.parse(File.read(#{path.inspect}, encoding: 'UTF-8')).each do |src, name|
          begin
            r = #{call}
            puts(r.contract ? 'CONTRACT' : 'NONE')
            r.errors.each { |e| puts "ERR:\#{e.message}" }
          rescue StandardError => e
            puts "RAISED:\#{e.message}"
          end
          puts '--'
        end
      RUBY
      out, err, _st = Open3.capture3(RbConfig.ruby, '-e', script)
      blocks = out.force_encoding('UTF-8').split("--\n").map(&:lines).map { |ls| ls.map(&:chomp) }
      assert_equal cases.size, blocks.size, "child output: #{out}#{err}"
      blocks
    end
  end

  def test_separator_refused_by_dispatcher
    ENTRIES.each do |_mod, _func, rel, cm|
      raw = File.read(File.join(REPO, 'examples', rel), encoding: 'UTF-8')
      name = File.basename(rel)
      expected = []
      cases = []
      SEPS.each do |sep|
        shapes(raw, cm, sep).each do |shape, src, line, col|
          cases << [src, name]
          expected << ["#{name} U+#{format('%04X', sep.ord)} #{shape}", ['NONE', "ERR:#{msg(sep.ord, line, col)}"]]
        end
      end
      cases << [raw, name]
      expected << ["#{name} LF copy", ['CONTRACT']]
      got = run_child(File.join(DIR, 'lib/runar_compiler'), 'RunarCompiler.send(:_parse_source, src, name)', cases)
      expected.zip(got).each { |(label, want), g| assert_equal want, g, label }
    end
  end

  def test_position
    cases = [
      ['X.runar.sol', "// é\u2028", msg(0x2028, 1, 6)],
      ['X.runar.py', "a\nb\u{1F600}\f", msg(0x0C, 2, 6)],
      ['X.runar.move', "a\rb\u0085", cr_msg(1, 2)],
      ['X.runar.move', "a\u0085b\r", msg(0x85, 1, 2)],
      ['X.runar.go', "a\rb\u2029", msg(0x2029, 1, 4)],
      ['X.runar.py', "a\rb\v", msg(0x0B, 1, 4)],
      [nil, "// c\u2028class X {}", msg(0x2028, 1, 5)],
      ['X.RUNAR.GO', "\v", msg(0x0B, 1, 1)],
    ]
    got = run_child(File.join(DIR, 'lib/runar_compiler'), 'RunarCompiler.send(:_parse_source, src, name)',
                    cases.map { |n, s, _| [s, n] })
    cases.zip(got).each { |(n, s, want), g| assert_equal ['NONE', "ERR:#{want}"], g, "#{n.inspect} #{s.inspect}" }
  end

  def test_direct_entries_refuse
    ENTRIES.each do |mod, func, rel, cm|
      raw = File.read(File.join(REPO, 'examples', rel), encoding: 'UTF-8')
      name = File.basename(rel)
      cases = SEPS.map { |sep| [shapes(raw, cm, sep)[0][1], name] } + [[raw, name]]
      got = run_child(File.join(DIR, "lib/runar_compiler/frontend/#{mod}"),
                      "RunarCompiler::Frontend.#{func}(src, name)", cases)
      SEPS.each_with_index do |sep, k|
        _, _, line, col = shapes(raw, cm, sep)[0]
        assert_equal ['NONE', "ERR:#{msg(sep.ord, line, col)}"], got[k], "#{name} U+#{format('%04X', sep.ord)}"
      end
      assert_equal ['CONTRACT'], got.last, "#{name}: LF copy"
    end
  end
end
