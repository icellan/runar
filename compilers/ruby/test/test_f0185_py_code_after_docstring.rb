# frozen_string_literal: true

# F-0185 (CL-BUG-158) — code after the closing quotes of a .runar.py
# triple-quoted string, on the same line, is refused, never skipped.
#
# Pre-fix, this tier's Python tokenizer skipped a whole line once it started
# at, or was still inside, a triple-quoted string, so
# `"""Verify."""; assert_(check_sig(sig, self.owner))` compiled to `827700a0`:
# the same bytes as the method with the check_sig deleted.
#
# Rule (the TS reference's, shared with the Go, Python, Zig and Java tiers,
# which already refuse these shapes): after a closing triple quote only
# whitespace or a `#` comment may follow on that line; anything else is
# refused with PY_STATEMENT_LINE_BREAK ("expected a line break between
# statements") at its first character.
#
# What this proves: through the CLI, this tier refuses the single-line,
# two-line, `'''`, no-semicolon, class- and module-docstring shapes with that
# diagnostic on the right line and emits no script; honest docstrings (alone,
# with a trailing `# comment` or whitespace, multi-line) still compile and
# keep the check_sig (`7600ad827700a0`).
# What it does NOT prove: anything about the other tiers (their own f0185
# tests).

require 'open3'
require 'tmpdir'
require_relative 'test_helper'

class F0185PyCodeAfterDocstringTest < Minitest::Test
  RUBY_CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)
  MSG = 'expected a line break between statements'
  CHECK = 'assert_(check_sig(sig, self.owner))'
  WITH_CHECK = '7600ad827700a0'
  HEAD = "from runar import SmartContract, PubKey, Sig, public, assert_, check_sig\n\n" \
         "class Escrow(SmartContract):\n    owner: PubKey\n\n" \
         "    def __init__(self, owner: PubKey):\n        super().__init__(owner)\n" \
         "        self.owner = owner\n\n    @public\n    def claim(self, sig: Sig):\n"
  TAIL = "        assert_(len(sig) > 0)\n"

  def self.claim(doc)
    HEAD + doc + TAIL
  end

  REFUSED = [
    ['single-line """', claim("        \"\"\"Verify.\"\"\"; #{CHECK}\n"), 12],
    ["single-line '''", claim("        '''Verify.'''; #{CHECK}\n"), 12],
    ['two-line """ closing line', claim("        \"\"\"Verify\n        more.\"\"\"; #{CHECK}\n"), 13],
    ["two-line ''' closing line", claim("        '''Verify\n        more.'''; #{CHECK}\n"), 13],
    ['no semicolon', claim("        \"\"\"Verify.\"\"\" #{CHECK}\n"), 12],
    ['class docstring',
     HEAD.sub("class Escrow(SmartContract):\n", "class Escrow(SmartContract):\n    \"\"\"C.\"\"\"; x: PubKey\n") +
       "        #{CHECK}\n", 4],
    ['module docstring', "\"\"\"M.\"\"\"; import os\n" + claim("        #{CHECK}\n"), 1],
    # Offset guards: trailing whitespace after the dropped code, a tab before
    # it, and CRLF line endings.
    ['80 trailing spaces after the code', claim("        \"\"\"Verify.\"\"\"; #{CHECK}#{' ' * 80}\n"), 12],
    ['tab before the code', claim("        \"\"\"Verify.\"\"\"\t#{CHECK}\n"), 12],
    ['CRLF', claim("        \"\"\"Verify.\"\"\"; #{CHECK}\n").gsub("\n", "\r\n"), 12],
    # Deliberate known divergence: two triple-quoted strings alone on one line.
    # ts/rs/rb refuse it (anything after a close other than ' ', "\t" or a
    # comment is refused); go/py/zig/java accept it. Kept as a refusal so no
    # tier ever scans on past a close; widening the other tiers is out of scope.
    ['two triple-quoted strings on one line', claim("        \"\"\"a\"\"\" \"\"\"b\"\"\"\n        #{CHECK}\n"), 12],
  ] + [
    # Only ' ' and "\t" count as whitespace after a close, identically in every
    # tier; any other character, alone or before a comment, is refused.
    ['NBSP', "\u00a0"], ['U+FEFF', "\ufeff"], ['NUL', "\0"],
  ].flat_map do |tag, ch|
    [
      ["#{tag} alone after the close", claim("        \"\"\"D.\"\"\"#{ch}\n        #{CHECK}\n"), 12],
      ["#{tag} before a comment", claim("        \"\"\"D.\"\"\"#{ch}# c\n        #{CHECK}\n"), 12],
    ]
  end.freeze

  # X-0008: U+0085, FF and U+2028 are now refused before the tokenizer, on
  # every surface, with the shared separator diagnostic (they used to be rows
  # of REFUSED above, refused with PY_STATEMENT_LINE_BREAK at line 12). Same
  # sources, still refused, now at the separator's exact line and column.
  SEPARATOR_REFUSED = [[0x85, "\u0085"], [0x0C, "\f"], [0x2028, "\u2028"]].flat_map do |cp, ch|
    diag = format('line separator U+%04X at line 12, column 17 is not allowed in a source file', cp)
    tag = format('U+%04X', cp)
    [
      ["#{tag} alone after the close", claim("        \"\"\"D.\"\"\"#{ch}\n        #{CHECK}\n"), diag],
      ["#{tag} before a comment", claim("        \"\"\"D.\"\"\"#{ch}# c\n        #{CHECK}\n"), diag],
    ]
  end.freeze

  ACCEPTED = [
    ['docstring alone', claim("        \"\"\"Verify.\"\"\"\n        #{CHECK}\n")],
    ['docstring + comment', claim("        \"\"\"Verify.\"\"\"  # c\n        #{CHECK}\n")],
    ["''' docstring + trailing spaces", claim("        '''Verify.'''   \n        #{CHECK}\n")],
    ['two-line docstring + comment', claim("        \"\"\"Verify\n        more.\"\"\"  # c\n        #{CHECK}\n")],
    ['two-line docstring alone', claim("        \"\"\"Verify\n        more.\"\"\"\n        #{CHECK}\n")],
    # F-0216: an escaped quote does not close the string.
    ['escaped quotes, one line', claim("        \"\"\"a \\\"\"\" \"\"\"\n        #{CHECK}\n        \"\"\"# end\"\"\"\n")],
    ['escaped quotes, later line', claim("        \"\"\"a\n        b \\\"\"\"\n        \"\"\"\n        #{CHECK}\n        \"\"\"# end\"\"\"\n")],
  ].freeze

  def run_cli(source)
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'Escrow.runar.py')
      File.write(path, source)
      stdout, stderr, status = Open3.capture3(RbConfig.ruby, RUBY_CLI, '--source', path, '--hex')
      [stdout.force_encoding('UTF-8'), stderr.force_encoding('UTF-8'), status]
    end
  end

  def test_code_after_closing_triple_quote_is_refused
    REFUSED.each do |name, src, line|
      out, err, status = run_cli(src)
      refute status.success?, "#{name}: compiled to #{out.strip}"
      assert_match(/Escrow\.runar\.py:#{line}(:\d+)?: #{Regexp.escape(MSG)}$/, "#{err}\n#{out}",
                   "#{name}: want #{MSG.inspect} at line #{line}")
    end
  end

  def test_separator_after_closing_triple_quote_is_refused
    SEPARATOR_REFUSED.each do |name, src, diag|
      out, err, status = run_cli(src)
      refute status.success?, "#{name}: compiled to #{out.strip}"
      assert_includes "#{err}\n#{out}", diag, name
      refute_includes "#{err}\n#{out}", MSG, "#{name}: refused by the tokenizer, not the X-0008 guard"
    end
  end

  def test_honest_docstrings_keep_the_check
    ACCEPTED.each do |name, src|
      out, err, status = run_cli(src)
      assert status.success?, "#{name}: refused: #{err}"
      assert_equal WITH_CHECK, out.strip.downcase, name
    end
  end
end
