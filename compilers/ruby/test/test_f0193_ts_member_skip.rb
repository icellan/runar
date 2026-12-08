# frozen_string_literal: true

# F-0193 / F-0255 -- on .runar.ts, a class member the parser does not use
# (get/set accessor, `async` / `override` / generator `*` marker, `x?:` / `x!:`
# property, untyped property, `static` property) never takes the members after
# it with it, and an accessor is never a contract method.
#
# Before the fix this tier's member skipper ran from an unrecognised member to
# the next `;` outside braces. A getter's `;` is inside its braces, so it ran
# through every later member: `get k() { ... }` between `release` and `refund`
# dropped `refund` from the script (CL-BUG-181).
#
# What this proves: the Ruby frontend keeps both public methods around each
# shape, ignores accessors, and refuses a `public` accessor, an untyped
# property and an unknown member shape. What it does NOT prove: the other tiers
# (their own suites and conformance/negatives/f0193-ts-class-member-skip-parity
# .test.ts, which also compares the scripts), or anything on chain.

require_relative 'test_helper'
require 'runar_compiler/frontend/parser_ts'

class F0193TsMemberSkipTest < Minitest::Test
  HEAD = "import { SmartContract, assert, checkSig } from 'runar-lang';\n" \
         "import type { PubKey, Sig } from 'runar-lang';\n" \
         "export class Escrow extends SmartContract {\n" \
         "  readonly a: PubKey;\n" \
         "  readonly b: PubKey;\n" \
         "  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }\n" \
         "  public release(sig: Sig) { assert(checkSig(sig, this.a)); }\n"
  REFUND = "  public refund(sig: Sig) { assert(checkSig(sig, this.b)); }\n"

  def src(extra, refund = REFUND)
    "#{HEAD}#{extra}#{refund}}\n"
  end

  def parse(source)
    RunarCompiler::Frontend.parse_ts(source, 'Escrow.runar.ts')
  end

  def messages(res)
    res.errors.map(&:message)
  end

  KEPT = {
    'getter' => "  get parties(): PubKey { return this.a; }\n",
    'setter' => "  set parties(v: PubKey) { }\n",
    'getter body with ; and braces' => "  get k(): bigint { const x = 1n; if (x > 0n) { return x; } return 2n; }\n",
    'getter object-type return' => "  get k(): { x: bigint; y: bigint } { return { x: 1n, y: 2n }; }\n",
    'getter without body' => "  get k(): bigint;\n",
    'static getter' => "  static get k(): bigint { return 1n; }\n",
    'static property, no ;' => "  static readonly k: bigint = 1n\n"
  }.freeze

  MARKED = ['public async ', 'public override ', 'public *', 'public async *'].freeze

  def test_later_members_survive
    cases = KEPT.map { |label, extra| [label, src(extra)] } +
            MARKED.map { |m| [m, src('', REFUND.sub('public ', m))] }
    cases.each do |label, source|
      res = parse(source)
      assert_equal [], messages(res), label
      assert_equal [%w[release public], %w[refund public]],
                   res.contract.methods.map { |m| [m.name, m.visibility] }, label
    end
  end

  def test_optional_and_definite_properties_are_properties
    %w[? !].each do |marker|
      res = parse(src('').sub('readonly b: PubKey;', "readonly b#{marker}: PubKey;"))
      assert_equal [], messages(res)
      assert_equal %w[a b], res.contract.properties.map(&:name)
    end
  end

  PUBLIC = "accessor 'open' is declared public: a get/set accessor is not a contract method " \
           'and never a spending entry point; declare a public method instead'

  def test_public_accessor_is_refused
    ["  public get open() { assert(true); }\n", "  public set open(v: bigint) { assert(v > 0n); }\n"].each do |decl|
      res = parse(src(decl))
      assert_includes messages(res), PUBLIC
      assert_equal %w[release refund], res.contract.methods.map(&:name)
    end
  end

  def test_untyped_property_is_refused
    ["  c = 5n;\n", "  c = 5n\n", "  static k = 7n\n"].each do |decl|
      res = parse(src(decl))
      assert(messages(res).any? { |m| m.include?('must have an explicit type annotation') }, decl)
      assert_equal %w[release refund], res.contract.methods.map(&:name)
    end
  end

  # Review round 2 (findings A, B, C): a body-less accessor without `;`, an
  # object type after `keyof` / `is` / `readonly` in an accessor's return
  # type, and an empty-bodied member with a non-identifier name. Each used to
  # end member parsing silently (`refund`, or `release` when placed first,
  # missing).
  RELEASE = "  public release(sig: Sig) { assert(checkSig(sig, this.a)); }\n"
  A_B = [
    "  get k(): bigint\n", "  set k(v: bigint): void\n", "  get k()\n",
    "  get k(): bigint\n    | ByteString\n", "  get k(): keyof { a: bigint } { }\n",
    "  get k(): this is { a: PubKey } { }\n", "  get k(): readonly { a: bigint }[] { }\n"
  ].freeze

  def test_accessor_never_takes_a_neighbour
    A_B.each do |member|
      [src(member), "#{HEAD.sub(RELEASE, member + RELEASE)}#{REFUND}}\n"].each do |source|
        res = parse(source)
        assert_equal [], messages(res), member
        assert_equal %w[release refund], res.contract.methods.map(&:name), member
      end
    end
  end

  def test_unnamed_member_is_refused
    ["  'x'() { }\n", "  ['x']() { }\n", "  0() { }\n", "  1n() { }\n", "  *'x'() { }\n",
     "  private 'x'() { }\n", "  'constructor'() { }\n", "  get k(): bigint { return 1n; } { }\n",
     "  get k(): bigint public\n"].each do |member|
      refute_empty messages(parse(src(member))), member
    end
  end

  # Review round 3 (finding X1): a `public` member typed inside an
  # accessor's brackets was skipped with them, silently losing `refund`.
  X1 = [
    ["  get k(): bigint { return 1n;\n", "  }\n"], ["  set k(v: bigint) {\n", "  }\n"],
    ["  private get k(): bigint {\n", "  }\n"], ["  get k(\n", "  ) { }\n"],
    ["  get k(): {\n", "  } { }\n"], ["  get k(): [\n", "  ] { }\n"]
  ].freeze

  def test_member_inside_accessor_brackets_is_refused
    X1.each do |open, close|
      res = parse("#{HEAD}#{open}#{REFUND}#{close}}\n")
      assert_includes messages(res),
                      "'public' inside a get/set accessor starts a class member; close the accessor's brackets before it"
    end
    res = parse(src("  get k(): bigint { const o = { public: 1n }; return o.public; }\n"))
    assert_equal [], messages(res)
    assert_equal %w[release refund], res.contract.methods.map(&:name)
  end

  def test_unknown_member_is_refused_and_skip_stops_at_its_end
    res = parse(src("  foo<T>(x: T) { assert(true); }\n"))
    assert_includes messages(res), "unsupported class member 'foo': expected a property, a method or the constructor"
    assert_equal %w[release refund], res.contract.methods.map(&:name)
  end
end
