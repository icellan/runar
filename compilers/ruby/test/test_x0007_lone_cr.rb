# frozen_string_literal: true

# X-0007 -- a lone carriage return ("\r" not followed by "\n") is refused on
# the .runar.ts/.sol/.move/.rs/.zig/.rb/.java/.go surfaces by the library
# dispatcher (+_parse_source+), before any tokenizer runs (.runar.go since F-0263), with the diagnostic
# every tier shares. Line = 1 + the LFs before the CR; column = 1 + the UTF-8
# bytes since the last LF.
#
# What this proves: the guard fires for each of those eight surfaces (and for
# no file name, which means .runar.ts), reports the first lone CR at the right
# position, and stays silent on CRLF, on .runar.py (X-0006: a line break
# there) and on an unknown extension.
# The per-format entries (Frontend.parse_ts, parse_sol, parse_move,
# parse_rust, parse_ruby, parse_zig, parse_java, parse_go) carry the same guard, as
# they carry the size guard (N-136): called directly on each format's comment-CR
# P2PKH they refuse and return no contract.
# What it does NOT prove: end-to-end compiles or the other tiers (see
# conformance/negatives/x0007-lone-cr-parity.test.ts).
#
# Each case runs in its own child process: this tier's TS and Ruby parsers
# share a constant namespace (see test_gk005_extension_dispatch.rb).

require 'open3'
require 'tmpdir'
require_relative 'test_helper'

class X0007LoneCrTest < Minitest::Test
  DIR = File.expand_path('..', __dir__)
  EXTS = %w[.runar.ts .runar.sol .runar.move .runar.rs .runar.zig .runar.rb .runar.java .runar.go].freeze

  def msg(line, col)
    "lone carriage return (\\r not followed by \\n) at line #{line}, column #{col} " \
      'is not allowed in a source file; use \\n or \\r\\n line endings'
  end

  # Error messages (or the raised error) from the library dispatcher.
  def errors(src, name)
    Dir.mktmpdir do |d|
      path = File.join(d, 'src')
      File.binwrite(path, src)
      script = <<~RUBY
        require_relative #{File.join(DIR, 'lib/runar_compiler').inspect}
        begin
          r = RunarCompiler.send(:_parse_source, File.read(#{path.inspect}, encoding: 'UTF-8'), #{name.inspect})
          r.errors.each { |e| puts "ERR:\#{e.message}" }
        rescue StandardError => e
          puts "RAISED:\#{e.message}"
        end
      RUBY
      out, err, _st = Open3.capture3(RbConfig.ruby, '-e', script)
      "#{out}#{err}".force_encoding('UTF-8').lines.map(&:chomp)
    end
  end

  REFUSED = [
    ['X.runar.sol', "a\r\nbb\rc", 2, 3],
    ['X.runar.move', "// é\r", 1, 6],
    ['X.runar.java', "x\r\r\ny\r", 1, 2],
    [nil, "// c\rclass X {}", 1, 5],
    ['', "// c\rclass X {}", 1, 5],
    # F-0263: inside a backtick string too, where Go discards the CR.
    ['X.runar.go', "package p\nvar x = `a\rb`", 2, 11],
  ] + EXTS.flat_map do |ext|
    [["X#{ext}", "\r", 1, 1], ["X#{ext}", "a // c\rb", 1, 7], ["X#{ext.upcase}", "a\rb", 1, 2]]
  end

  SILENT = [['X.runar.py', "a  # c\rb"], ['X.txt', "\r"]] +
           EXTS.map { |ext| ["X#{ext}", "a\r\nb\r\n"] }

  def test_lone_cr_refused
    REFUSED.each do |name, src, line, col|
      assert_equal ["ERR:#{msg(line, col)}"], errors(src, name), "#{name.inspect} #{src.inspect}"
    end
  end

  def test_guard_silent
    SILENT.each do |name, src|
      got = errors(src, name)
      refute(got.any? { |l| l.include?('lone carriage return') }, "#{name} #{src.inspect}: #{got}")
      refute_empty got, "#{name}: no output at all from the child"
    end
  end

  REPO = File.expand_path('../../..', __dir__)
  DIRECT = [
    %w[parser_ts parse_ts ts/p2pkh/P2PKH.runar.ts //],
    %w[parser_sol parse_sol sol/p2pkh/P2PKH.runar.sol //],
    %w[parser_move parse_move move/p2pkh/P2PKH.runar.move //],
    %w[parser_rust parse_rust rust/p2pkh/P2PKH.runar.rs //],
    %w[parser_zig parse_zig zig/p2pkh/P2PKH.runar.zig //],
    %w[parser_ruby parse_ruby ruby/p2pkh/P2PKH.runar.rb #],
    %w[parser_java parse_java java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java //],
    %w[parser_go parse_go go/p2pkh/P2PKH.runar.go //],
  ].freeze

  # Calls Frontend.<func> directly in a child; prints CONTRACT or the errors.
  def direct(mod, func, src, name)
    Dir.mktmpdir do |d|
      path = File.join(d, 'src')
      File.binwrite(path, src)
      script = <<~RUBY
        require_relative #{File.join(DIR, "lib/runar_compiler/frontend/#{mod}").inspect}
        r = RunarCompiler::Frontend.#{func}(File.read(#{path.inspect}, encoding: 'UTF-8'), #{name.inspect})
        puts(r.contract ? 'CONTRACT' : 'NONE')
        r.errors.each { |e| puts "ERR:\#{e.message}" }
      RUBY
      out, err, _st = Open3.capture3(RbConfig.ruby, '-e', script)
      "#{out}#{err}".force_encoding('UTF-8').lines.map(&:chomp)
    end
  end

  def test_direct_entries_refuse
    DIRECT.each do |mod, func, rel, cm|
      raw = File.read(File.join(REPO, 'examples', rel), encoding: 'UTF-8')
      lines = raw.split("\n", -1)
      hi = lines.index { |l| l =~ /hash160\(/i && l =~ /assert|require/i }
      ci = (hi + 1...lines.size).find { |i| lines[i] =~ /check_?sig\(/i }
      src = lines[0..hi].join("\n") + "  #{cm} c\r" + lines[ci..].join("\n")
      want = msg(hi + 1, lines[hi].bytesize + "  #{cm} c".bytesize + 1)
      name = File.basename(rel)
      assert_equal ['NONE', "ERR:#{want}"], direct(mod, func, src, name), name
      assert_equal ['CONTRACT'], direct(mod, func, raw, name), "#{name}: LF copy"
    end
  end
end
