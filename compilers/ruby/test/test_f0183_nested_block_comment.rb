# frozen_string_literal: true

# F-0183 (CL-BUG-142): .runar.rs and .runar.move block comments nest, as in
# rustc and the Move compiler.
#
# Pre-fix, both lexers ended a block comment at the first `*/`. A method
# commented out around an inner comment (`/* x /* y */ <method> */`) was lexed
# as live code and became a public spending entry point; with an
# `assert!(true)` body it compiled to an always-true dispatch arm in every
# tier. An unclosed `/*` was accepted silently.
#
# What this proves: the commented-out `debug` method is not in the parsed
# method list on either surface (only `unlock` is), with no errors; boundary
# shapes (`/*/`, `/**/`, a `/*` inside a line comment) lex as rustc does; an
# unclosed comment is refused with "unterminated block comment" at the line
# and 0-based column of the outermost `/*`.
# What it does not prove: the emitted bytes and the other six tiers
# (conformance/negatives/f0183-nested-block-comment-parity.test.ts pins those
# against the control contract, fold ON and OFF).

require_relative 'test_helper'

class TestF0183NestedBlockComment < Minitest::Test
  MSG = 'unterminated block comment'

  RS_HEAD = <<~SRC
    use runar::prelude::*;
    #[runar::contract]
    pub struct RsNest2 {
        #[readonly]
        pub pk: PubKey,
    }
    impl RsNest2 {
        pub fn unlock(&self, sig: &Sig) {
            assert!(check_sig(sig, self.pk));
        }
    }
  SRC

  RS_DEBUG = <<~SRC
    impl RsNest2 {
        pub fn debug(&self) {
            assert!(true);
        }
    }
  SRC

  MV_DEBUG = <<-SRC
    public fun debug(contract: &MvNest) {
        assert!(true, 0);
    }
  SRC

  def self.mv(inner)
    <<~SRC + inner + "}\n"
      module MvNest {
          use runar::types::{PubKey, Sig};
          use runar::crypto::{check_sig};

          struct MvNest {
              pk: PubKey,
          }

          public fun unlock(contract: &MvNest, sig: Sig) {
              assert!(check_sig(sig, contract.pk), 0);
          }
    SRC
  end

  HIDDEN = {
    'rs probe' => [RS_HEAD + "/* disabled /* nested */\n" + RS_DEBUG + "// */\n", 'RsNest2.runar.rs'],
    'rs three deep' => [RS_HEAD + "/* a /* b /* c */ d */\n" + RS_DEBUG + "*/\n", 'RsNest2.runar.rs'],
    'rs doc comment' => [RS_HEAD + "/** doc /* inner */\n" + RS_DEBUG + "*/\n", 'RsNest2.runar.rs'],
    'rs /*/ opens' => [RS_HEAD + "/* /*/ */\n" + RS_DEBUG + "*/\n", 'RsNest2.runar.rs'],
    'rs /**/ closed' => ['/**/' + RS_HEAD + "/***/\n", 'RsNest2.runar.rs'],
    'rs // in block' => [RS_HEAD + "/* // */\n", 'RsNest2.runar.rs'],
    'move probe' => [mv("    /* disabled /* nested */\n" + MV_DEBUG + "    // */\n"), 'MvNest.runar.move'],
    'move /*/ opens' => [mv("    /* /*/ */\n" + MV_DEBUG + "    */\n"), 'MvNest.runar.move']
  }.freeze

  UNTERMINATED = {
    'rs plain' => [RS_HEAD + '/* tail', 'RsNest2.runar.rs', '12:0'],
    'rs one level open' => [RS_HEAD + "/* a /* b */\n", 'RsNest2.runar.rs', '12:0'],
    'rs lone opener' => [RS_HEAD + '/*', 'RsNest2.runar.rs', '12:0'],
    'rs in a body' => [RS_HEAD.sub('assert!(check_sig', '/* assert!(check_sig'), 'RsNest2.runar.rs', '9:8'],
    'move plain' => [mv('') + '/* tail', 'MvNest.runar.move', '13:0'],
    'move one level open' => [mv('') + "/* a /* b */\n", 'MvNest.runar.move', '13:0'],
    'move in a body' => [mv('').sub('assert!(check_sig', '/* assert!(check_sig'), 'MvNest.runar.move', '10:8']
  }.freeze

  def parse(source, file_name)
    RunarCompiler.send(:_parse_source, source, file_name)
  end

  def test_nested_comment_hides_method
    HIDDEN.each do |name, (src, file)|
      result = parse(src, file)
      assert_empty result.errors.map(&:format_message), name
      assert_equal ['unlock'], result.contract.methods.map(&:name), name
    end
  end

  def test_line_comment_opener_is_not_a_comment
    result = parse(RS_HEAD + "// /* not an opener\n" + RS_DEBUG, 'RsNest2.runar.rs')
    assert_empty result.errors.map(&:format_message)
    assert_equal %w[unlock debug], result.contract.methods.map(&:name)
  end

  def test_unterminated_block_comment_is_refused
    UNTERMINATED.each do |name, (src, file, at)|
      messages = parse(src, file).errors.map(&:format_message)
      assert_includes messages, "#{file}:#{at}: #{MSG}", name
    end
  end
end
