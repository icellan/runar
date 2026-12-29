# frozen_string_literal: true

# N-004 (CL-BUG-257) — stray class-level tokens in .runar.rb.
#
# The parser skipped any class-body token it did not recognise and ignored
# everything after the class's `end`. An INDENTED `=begin` is not a comment in
# Ruby: it lexes as `=` then `begin`, both were skipped, the "commented-out"
# `drain` became a method, the block's `end` closed the class, and the real
# guarded `unlock` was dropped with no diagnostic, leaving `drain`
# (assert true) as the only spend path.
#
# The rule is the TS reference's: a class-body token other than `prop`,
# `runar_public`, `params`, `def` or a bare `private` / `public` marker is
# refused with "Unexpected token in class body: '<tok>'", and the first token
# after the class's `end` with "Unexpected token after class end: '<tok>'".
#
# What this proves: the indented backdoor, stray class-body tokens and trailing
# code after the class are parse errors whose first diagnostic carries the
# shared text at the offending token's line; bare `private` / `public` markers
# and trailing blank lines and comments still parse cleanly.
# What it does not prove: emitted bytes, other tiers (see
# conformance/negatives/n004-rb-stray-token-parity.test.ts), characters the
# tokenizer drops, or a class with no closing `end`.

require_relative 'test_helper'
require 'runar_compiler/frontend/parser_ruby'

class TestN004RubyStrayTokens < Minitest::Test
  def p2pkh(body, tail)
    [
      "require 'runar'",
      '',
      'class P2PKH < Runar::SmartContract',
      '  prop :pub_key_hash, Addr',
      '',
      '  def initialize(pub_key_hash)',
      '    super(pub_key_hash)',
      '    @pub_key_hash = pub_key_hash',
      '  end',
      body,
      '  runar_public sig: Sig, pub_key: PubKey',
      '  def unlock(sig, pub_key)',
      '    assert hash160(pub_key) == @pub_key_hash',
      '    assert check_sig(sig, pub_key)',
      '  end',
      'end',
      tail,
    ].join("\n")
  end

  def indented
    p2pkh([
      '',
      '  =begin',
      '  Old debugging entry point, disabled:',
      '  runar_public sig: Sig, pk: PubKey',
      '  def drain(sig, pk)',
      '    assert true',
      '  end',
      'end',
      '  =end',
      '',
    ].join("\n"), '')
  end

  def parse(source)
    RunarCompiler.send(:_parse_source, source, 'P2PKH.runar.rb')
  end

  def body(tok)
    "Unexpected token in class body: '#{tok}'"
  end

  def after(tok)
    "Unexpected token after class end: '#{tok}'"
  end

  def test_stray_class_level_tokens_are_refused
    [
      ['indented =begin backdoor', indented, body('='), 11],
      ['stray 42 + ?', p2pkh("\n  42 + ?\n", ''), body('42'), 11],
      ['stray = end', p2pkh("\n  = end\n", ''), body('='), 11],
      ['bare identifier', p2pkh("\n  foo\n", ''), body('foo'), 11],
      ['identifier after class', p2pkh('', "foo\n"), after('foo'), 17],
      ['end after class', p2pkh('', "end\n"), after('end'), 17],
      ['method after class', p2pkh('', "def drain(sig)\n  assert true\nend\n"), after('def'), 17],
      ['class after class', p2pkh('', "class Other < Runar::SmartContract\nend\n"), after('class'), 17],
    ].each do |name, src, want, line|
      msgs = parse(src).errors.map(&:message)
      refute_empty msgs, "#{name}: parsed with no errors"
      assert msgs.first.end_with?(want), "#{name}: first error #{msgs.first.inspect}, want #{want.inspect}"
      assert_includes msgs.first, "P2PKH.runar.rb:#{line}:", "#{name}: location"
    end
  end

  def test_visibility_markers_and_trailing_blanks_are_accepted
    {
      'plain' => p2pkh('', ''),
      'private / public' => p2pkh("\n  private\n\n  public\n", ''),
      'trailing comment' => p2pkh('', "\n# trailing note\n\n"),
    }.each do |name, src|
      r = parse(src)
      assert_empty r.errors.map(&:message), name
      refute_nil r.contract, name
    end
  end

  # F-0186: in Ruby, `assert(x) || y` asserts only x. A token after the
  # argument of an assert statement is refused at that token, never folded
  # into the condition (`assert(a == @k) || b` used to compile here as
  # assert((a == k) || b)). Cross-tier gate:
  # conformance/negatives/f0186-rb-assert-trailing-operator-parity.test.ts.
  def f0186_src(body)
    "require 'runar'\n\nclass AParOr < Runar::SmartContract\n  prop :k, Bigint\n\n" \
      "  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n" \
      "  runar_public a: Bigint, b: Boolean, c: Bigint\n  def unlock(a, b, c)\n    #{body}\n  end\nend\n"
  end

  def test_f0186_token_after_assert_argument_is_refused
    [
      ['assert(a == @k) || b', 20, '||'],
      ['assert(a == @k) - c', 20, '-'],
      ['assert(a == @k) if b', 20, 'if'],
      ['assert a == @k if b', 19, 'if'],
    ].each do |body, at, tok|
      msgs = RunarCompiler::Frontend.parse_ruby(f0186_src(body), 'AParOr.runar.rb').errors.map(&:message)
      want = "AParOr.runar.rb:13:#{at}: Unsupported statement starting with '#{tok}'"
      assert_equal want, msgs.first, "#{body}: #{msgs.inspect}"
    end
    ['assert(a == @k)', 'assert a == @k || b', 'assert(a == @k) # || b'].each do |body|
      r = RunarCompiler::Frontend.parse_ruby(f0186_src(body), 'AParOr.runar.rb')
      assert_empty r.errors.map(&:message), body
      refute_nil r.contract, body
    end
  end

  # X-0029: Ruby binds `or` / `and` looser than a command call, so
  # `assert a == @k or b` natively asserts only `a == @k`. A keyword `or` /
  # `and` at depth 0 of a command-form assert argument is refused at the
  # keyword (it compiled as assert((a == k) || b), weaker than native).
  # Inside parentheses it keeps its
  # whole-expression meaning. Cross-tier gate:
  # conformance/negatives/x0029-rb-assert-keyword-or-and-parity.test.ts.
  def test_x0029_keyword_or_and_in_command_assert_is_refused
    [
      ['assert a == @k or b', 19, 'or'],
      ['assert a == @k and b', 19, 'and'],
      ['assert (a == @k) or b', 21, 'or'],
      ['assert b or a == @k', 13, 'or'],
      ['assert a == @k || b or b', 24, 'or'],
      ['assert(a == @k or b)', 19, 'or'],
    ].each do |body, at, tok|
      msgs = RunarCompiler::Frontend.parse_ruby(f0186_src(body), 'AParOr.runar.rb').errors.map(&:message)
      want = "AParOr.runar.rb:13:#{at}: Unsupported statement starting with '#{tok}'"
      assert_equal want, msgs.first, "#{body}: #{msgs.inspect}"
    end
    ['assert (a == @k or b)', 'assert a == @k || (b and b)'].each do |body|
      r = RunarCompiler::Frontend.parse_ruby(f0186_src(body), 'AParOr.runar.rb')
      assert_empty r.errors.map(&:message), body
      refute_nil r.contract, body
    end
  end

  # X-0030: Ruby gives `or` / `and` equal precedence below `=`, `?:`, `||`
  # and `&&`, and gives `not` an operand that runs up to the next `or` /
  # `and`. Where this parser's reading (`||` / `&&` / `!` at their own
  # levels) can differ, the keyword is refused at the stated token:
  # `x = a == @k or b` is `(x = a == @k) or b`, `b or d and e` is
  # `(b or d) and e`, `b or d ? e : b` is `b or (d ? e : b)`, `not b || d` is
  # `not (b || d)`. Shapes that mean the same either way keep parsing.
  # Cross-tier gate:
  # conformance/negatives/x0030-rb-keyword-precedence-parity.test.ts.
  def x0030_src(body)
    "require 'runar'\n\nclass KwMix < Runar::SmartContract\n  prop :k, Bigint\n\n" \
      "  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n" \
      "  runar_public a: Bigint, b: Boolean, d: Boolean, e: Boolean\n" \
      "  def unlock(a, b, d, e)\n    #{body}\n  end\nend\n"
  end

  def test_x0030_keyword_precedence_divergence_is_refused
    [
      ['x = a == @k or b', 16, 'or'],
      ['assert (b or d and e)', 19, 'and'],
      ['assert (b || d and e)', 19, 'and'],
      ['assert (b or d ? e : b)', 14, 'or'],
      ['assert not b || d', 11, 'not'],
      ['assert b || not d', 16, 'not'],
      ['assert b == d == e', 18, '=='],
      ['assert not(b) == d', 11, 'not'],
      ['assert b || not(b) == d', 16, 'not'],
      ['assert (not b ? d : e)', 12, 'not'],
      ['x = not b || d', 8, 'not'],
      # F-0217: a statement that does not end at its line break, or that starts with a Ruby keyword.
      ['x = 1 if b', 10, 'if'],
      ['x = 1 unless b', 10, 'unless'],
      ['@k = a if b', 11, 'if'],
      ['x = a assert b', 10, 'assert'],
      ['begin', 4, 'begin'],
    ].each do |body, at, tok|
      msgs = RunarCompiler::Frontend.parse_ruby(x0030_src(body), 'KwMix.runar.rb').errors.map(&:message)
      assert_equal ["KwMix.runar.rb:13:#{at}: Unsupported statement starting with '#{tok}'"], msgs, body
    end
    [
      "if b and d or e\n      assert e\n    end",
      'assert (not b == d)',
      'assert (not b or d)',
      'x = (b or d)',
      'assert not b',
      'assert not (b) == d',
      'x = (not(b)) == d',
      "if b\n      assert e else assert d end",
    ].each do |body|
      r = RunarCompiler::Frontend.parse_ruby(x0030_src(body), 'KwMix.runar.rb')
      assert_empty r.errors.map(&:message), body
      refute_nil r.contract, body
    end
  end
end
