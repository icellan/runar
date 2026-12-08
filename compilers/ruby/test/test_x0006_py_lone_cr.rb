# frozen_string_literal: true

# X-0006 — a lone carriage return ("\r" not followed by "\n") is a line break
# in a .runar.py source, as it is in CPython and in the Go, Python, Zig and
# Java tiers.
#
# Pre-fix, this tier's Python tokenizer split lines on "\n" only. A lone "\r"
# therefore did not end a `#` comment, and the statement after it (which every
# editor shows on its own line) became part of the comment:
# `"""D."""  # c\r        assert_(check_sig(sig, self.owner))` compiled to
# `827700a0`, the method with the check_sig deleted.
#
# Rule: before tokenizing, every "\r" not followed by "\n" becomes "\n". LF
# and CRLF sources are unchanged by construction.
#
# What this proves: through the CLI, this tier keeps the statement after a
# lone CR in every listed placement, emitting the bytes go/py/zig/java emit,
# fold ON and OFF, and refuses the shapes those four tiers refuse
# (inconsistent indent after the CR, a lone CR inside a one-line literal).
# What it does NOT prove: anything about the other tiers (TS and Rust have
# their own x0006 tests), nor about the other eight surface formats.

require 'open3'
require 'tmpdir'
require_relative 'test_helper'

class X0006PyLoneCrTest < Minitest::Test
  RUBY_CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)
  HEAD = "from runar import SmartContract, PubKey, Sig, public, assert_, check_sig\n\n" \
         "class Escrow(SmartContract):\n    owner: PubKey\n\n" \
         "    def __init__(self, owner: PubKey):\n        super().__init__(owner)\n" \
         "        self.owner = owner\n\n    @public\n    def claim(self, sig: Sig):\n"
  TAIL = "        assert_(len(sig) > 0)\n"
  I = '        '
  C = 'assert_(check_sig(sig, self.owner))'
  WITH_CHECK = '7600ad827700a0'
  LEN_THEN_CHECK = '76827700a2697600ad827700a0'

  # [name, source, expected hex] — expected hex from go/py/zig/java.
  KEPT = [
    ['docstring + comment + CR', "#{HEAD}#{I}\"\"\"D.\"\"\"  # c\r#{I}#{C}\n#{TAIL}", WITH_CHECK],
    ['statement + comment + CR', "#{HEAD}#{I}assert_(len(sig) >= 0)  # c\r#{I}#{C}\n#{TAIL}", LEN_THEN_CHECK],
    ['statement + comment + CR, check last', "#{HEAD}#{I}assert_(len(sig) >= 0)  # c\r#{I}#{C}\n", '76827700a26900ac'],
    ['statement + CR, no comment', "#{HEAD}#{I}assert_(len(sig) >= 0)\r#{I}#{C}\n#{TAIL}", LEN_THEN_CHECK],
    ['docstring + CR, no comment', "#{HEAD}#{I}\"\"\"D.\"\"\"\r#{I}#{C}\n#{TAIL}", WITH_CHECK],
    ['comment-only line + CR', "#{HEAD}#{I}# c\r#{I}#{C}\n#{TAIL}", WITH_CHECK],
    ['multi-line docstring close + CR', "#{HEAD}#{I}\"\"\"D.\n#{I}more.\"\"\"\r#{I}#{C}\n#{TAIL}", WITH_CHECK],
    ['multi-line docstring close + comment + CR', "#{HEAD}#{I}\"\"\"D.\n#{I}more.\"\"\"  # c\r#{I}#{C}\n#{TAIL}", WITH_CHECK],
    ['decorator + comment + CR', HEAD.sub("    @public\n", "    @public  # c\r") + "#{I}#{C}\n#{TAIL}", WITH_CHECK],
    ['decorator + CR', HEAD.sub("    @public\n", "    @public\r") + "#{I}#{C}\n#{TAIL}", WITH_CHECK],
    ['def + CR', HEAD.sub("def claim(self, sig: Sig):\n", "def claim(self, sig: Sig):\r") + "#{I}#{C}\n#{TAIL}", WITH_CHECK],
    ['def + comment + CR', HEAD.sub("def claim(self, sig: Sig):\n", "def claim(self, sig: Sig):  # c\r") + "#{I}#{C}\n#{TAIL}", WITH_CHECK],
    ['CR inside parentheses', "#{HEAD}#{I}assert_(check_sig(sig,\r#{I}    self.owner))\n#{TAIL}", WITH_CHECK],
    ['comment + CR inside parentheses', "#{HEAD}#{I}assert_(check_sig(sig,  # c\r#{I}    self.owner))\n#{TAIL}", WITH_CHECK],
    ['comment + CR, code at EOF', "#{HEAD}#{I}assert_(len(sig) > 0)  # c\r#{I}#{C}", '76827700a06900ac'],
    ['CRLF file with one lone CR', "#{HEAD}#{I}assert_(len(sig) >= 0)  # c\r#{I}#{C}\n#{TAIL}".gsub("\n", "\r\n"), LEN_THEN_CHECK],
    ['all-CR file', "#{HEAD}#{I}#{C}\n#{TAIL}".gsub("\n", "\r"), WITH_CHECK],
    # Controls: already compiled with the check before the fix.
    ['control: LF', "#{HEAD}#{I}\"\"\"D.\"\"\"  # c\n#{I}#{C}\n#{TAIL}", WITH_CHECK],
    ['control: CRLF', "#{HEAD}#{I}#{C}\n#{TAIL}".gsub("\n", "\r\n"), WITH_CHECK],
    ['control: CR CR LF', "#{HEAD}#{I}assert_(len(sig) >= 0)  # c\r\r\n#{I}#{C}\n#{TAIL}", LEN_THEN_CHECK],
    ['control: CR inside a multi-line docstring', "#{HEAD}#{I}\"\"\"D.\r#{I}more.\"\"\"\n#{I}#{C}\n#{TAIL}", WITH_CHECK],
    ['control: CR at EOF', "#{HEAD}#{I}#{C}\n#{I}assert_(len(sig) > 0)\r", WITH_CHECK],
  ].freeze

  # Refused by go/py/zig/java; this tier compiled them with the check dropped
  # (indent rows) or with a different literal (string row).
  REFUSED = [
    ['comment + CR + dedent', "#{HEAD}#{I}assert_(len(sig) >= 0)  # c\r    #{C}\n#{TAIL}"],
    ['comment + CR + deeper indent', "#{HEAD}#{I}assert_(len(sig) >= 0)  # c\r            #{C}\n#{TAIL}"],
    ['CR inside a one-line bytes literal', "#{HEAD}#{I}assert_(sig != b'ab\rcd')\n#{I}#{C}\n#{TAIL}"],
  ].freeze

  FOLD_MODES = [[], ['--disable-constant-folding']].freeze

  def run_cli(source, extra)
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'Escrow.runar.py')
      File.binwrite(path, source)
      stdout, stderr, status = Open3.capture3(RbConfig.ruby, RUBY_CLI, '--source', path, '--hex', *extra)
      [stdout.force_encoding('UTF-8'), stderr.force_encoding('UTF-8'), status]
    end
  end

  def test_lone_cr_is_a_line_break_and_keeps_every_statement
    FOLD_MODES.each do |extra|
      KEPT.each do |name, src, hex|
        out, err, status = run_cli(src, extra)
        assert status.success?, "#{extra} #{name}: refused: #{err}"
        assert_equal hex, out.strip.downcase, "#{extra} #{name}"
      end
    end
  end

  def test_lone_cr_shapes_the_other_tiers_refuse_are_refused
    FOLD_MODES.each do |extra|
      REFUSED.each do |name, src|
        out, _err, status = run_cli(src, extra)
        refute status.success?, "#{extra} #{name}: compiled to #{out.strip}"
      end
    end
  end
end
