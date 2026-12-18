# frozen_string_literal: true

# F-0741 (CX-BUG-040): a .runar.go block comment left open at end of file is
# an error at its opening `/*`, as in Go ("comment not terminated").
#
# Pre-fix this tier's Go lexer stopped the comment scan at EOF with no
# diagnostic, so a complete contract followed by an unclosed `/*` compiled
# (009c), while the Go and Rust tiers refused it.
#
# What this proves: an unclosed comment after a complete contract (on its own
# line, or as the file's last two bytes) is refused with "unterminated block
# comment" at the line and 0-based column of `/*`; a closed comment and a
# non-nesting `/* a /* b */` parse with no errors.
# What it does not prove: the other tiers
# (conformance/negatives/f0741-go-unterminated-block-comment-parity.test.ts).

require_relative 'test_helper'

class TestF0741GoUnterminatedBlockComment < Minitest::Test
  MSG = 'unterminated block comment'
  FILE = 'A.runar.go'

  BASE = <<~SRC
    package contract

    import runar "github.com/icellan/runar/packages/runar-go"

    type A struct {
    \trunar.SmartContract
    \tK runar.Bigint `runar:"readonly"`
    }

    func (c *A) Unlock(x runar.Bigint) {
    \trunar.Assert(x == c.K)
    }
  SRC

  def parse(source)
    RunarCompiler.send(:_parse_source, source, FILE)
  end

  def test_unclosed_comment_is_refused
    [[BASE + "\n  /* never closed\n", '14:2'], [BASE + '/*', '13:0']].each do |src, at|
      assert_equal ["#{FILE}:#{at}: #{MSG}"], parse(src).errors.map(&:format_message), at
    end
  end

  def test_closed_comments_are_accepted
    ["\n/* closed */\n", "\n/* a /* b */\n"].each do |tail|
      assert_empty parse(BASE + tail).errors.map(&:format_message), tail
    end
  end
end
