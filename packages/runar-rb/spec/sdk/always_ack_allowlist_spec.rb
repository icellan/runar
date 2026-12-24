# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'tmpdir'
require 'fileutils'
require 'ripper'

# Testing-gap remediation Phase A5 (Ruby tier): machine-checked gate on the
# always-ack MockProvider escape hatches (MockProvider.always_ack,
# disable_broadcast_validation, enable_broadcast_validation(false)).
#
# A spec file may only use one of those escape hatches if it has a matching
# entry in always_ack_allowlist.json. Enforced in BOTH directions: it fails on
# unlisted always-ack usage (someone quietly re-disabling the fund-safety net)
# AND on stale entries (a file that no longer needs always-ack, or that was
# deleted) — so the list can only shrink.
#
# Mirrors packages/runar-sdk/src/__tests__/always-ack-allowlist.test.ts,
# packages/runar-go/always_ack_allowlist_test.go and
# packages/runar-rs/tests/always_ack_allowlist.rs.
#
# Known gaps (F-0082). The scan parses with Ripper, so it cannot lose sync.
# Helper tracking covers ONLY named methods and blocks called by name: `def`,
# `def self.`, `let` / `subject` and `define_method`, resolved by name across
# spec/ (`let` per file, or from a non-_spec.rb support file). These are NOT
# tracked, so a file that opts out through them is not flagged:
#   - instance variables assigned in a `before` block of a shared context in
#     spec/support (`before { @p = MockProvider.new(validate_broadcasts: false) }`)
#     and read by the consuming spec;
#   - constants defined in spec/support holding a provider or a lambda
#     (`ACK_PROV = ...`, `MK = -> { ... }`);
#   - `alias` / `alias_method` of a helper, and `method(:name)` passed as a
#     block;
#   - a `let` in a shared context defined in another *_spec.rb, `send` with a
#     name built at run time, `eval`, and subclasses or hand-rolled providers
#     that override `broadcast`.
# A file that Ripper cannot parse is checked by the regex only.
# rubocop:disable RSpec/DescribeClass
RSpec.describe 'always-ack MockProvider allowlist (Phase A5)' do
  # rubocop:enable RSpec/DescribeClass

  PACKAGE_ROOT = File.expand_path('../..', __dir__)
  ALLOWLIST_PATH = File.join(PACKAGE_ROOT, 'always_ack_allowlist.json')
  SELF_REL = 'spec/sdk/always_ack_allowlist_spec.rb'
  VALID_CATEGORIES = %w[structure-only negative-api fixture-shape pending-a3].freeze

  # Call-site patterns only. The DEFINITIONS live in lib/runar/sdk/provider.rb;
  # the scan walks spec/ and lib/ but excludes that file explicitly
  # (PROVIDER_REL), so the provider is never self-referentially allowlisted.
  ALWAYS_ACK_PATTERN = /
    MockProvider\.always_ack |
    disable_broadcast_validation |
    enable_broadcast_validation\(\s*false\s*\)
  /x

  let(:allowlist) { JSON.parse(File.read(ALLOWLIST_PATH))['entries'] }

  # F-0082: the regex alone missed the constructor opt-out, ivar writes,
  # aliases, send/public_send by name, spec/support and other non-*_spec.rb
  # files, and helpers defined in one file and called from another. The
  # Ripper checks below catch those; the regex stays so the scan is a
  # superset of what it was.
  PROVIDER_REL = 'lib/runar/sdk/provider.rb'
  HATCH_NAMES = %w[always_ack disable_broadcast_validation].freeze
  FLAG_NAMES = %w[validate_broadcasts @validate_broadcasts].freeze
  ENABLE = 'enable_broadcast_validation'
  DYNAMIC_NAMES = (HATCH_NAMES + FLAG_NAMES + [ENABLE]).freeze
  CALL_NODES = %i[call fcall vcall command command_call].freeze

  # MAX_ALLOWLIST_ENTRIES ratchet, as in the TS tier: lower it when an entry
  # is removed, never raise it to admit a new one.
  MAX_ALLOWLIST_ENTRIES = 1

  def sexp_nodes(node, &blk)
    return unless node.is_a?(Array)

    yield node if node.first.is_a?(Symbol)
    node.each { |c| sexp_nodes(c, &blk) }
  end

  def literal_true?(node)
    node.is_a?(Array) && node.first == :var_ref && node[1][0..1] == [:@kw, 'true']
  end

  # Arguments of an enable_broadcast_validation call, or :none when the
  # node is not such a call. nil args means a bare call (default true).
  def enable_args(node)
    case node.first
    when :method_add_arg
      callee = node[1]
      return :none unless %i[call fcall].include?(callee.first) && callee.last.is_a?(Array) &&
                          callee.last[0..1] == [:@ident, ENABLE]

      block = node[2]&.dig(1)
      block && block[1]
    when :command_call
      return :none unless node[3].is_a?(Array) && node[3][0..1] == [:@ident, ENABLE]

      node[4] && node[4][1]
    when :command
      return :none unless node[1][0..1] == [:@ident, ENABLE]

      node[2] && node[2][1]
    when :call, :fcall, :vcall
      # bare call, no arguments: the default is true
      node.last.is_a?(Array) && node.last[0..1] == [:@ident, ENABLE] ? nil : :none
    else
      :none
    end
  end

  # True when the subtree opts out of broadcast validation by itself.
  def direct_hit?(tree)
    allowed_enable = []
    sexp_nodes(tree) do |n|
      args = enable_args(n)
      next if args == :none
      return true unless args.nil? || (args.size == 1 && literal_true?(args[0]))

      sexp_nodes(n) { |m| allowed_enable << m.object_id if m[0..1] == [:@ident, ENABLE] }
    end
    sexp_nodes(tree) do |n|
      case n.first
      when :@ident, :@ivar, :@const
        return true if HATCH_NAMES.include?(n[1]) || FLAG_NAMES.include?(n[1])
        return true if n[1] == ENABLE && !allowed_enable.include?(n.object_id) && !n.equal?(tree)
      when :@tstring_content
        return true if DYNAMIC_NAMES.include?(n[1])
      when :assoc_new
        key = n[1]
        named = key[0..1] == [:@label, 'validate_broadcasts:'] ||
                (key.first == :symbol_literal && key.dig(1, 1, 1) == 'validate_broadcasts')
        return true if named && !literal_true?(n[2])
      end
    end
    false
  end

  # Ack-producing helpers: `def name` anywhere is callable from any file once
  # required/included; `let(:name)` is visible in its own file, or in every
  # file when it sits in a shared helper (anything not named *_spec.rb).
  def helper_defs(tree)
    defs = []
    sexp_nodes(tree) do |n|
      case n.first
      when :def
        defs << [n[1][1], n[3], :def]
      when :defs
        defs << [n[3][1], n[5], :def]
      when :method_add_block
        call = n[1]
        next unless call.first == :method_add_arg && call[1].first == :fcall &&
                    %w[let let! subject define_method].include?(call[1][1][1])

        sym = call.dig(2, 1, 1, 0)
        name = sym&.first == :symbol_literal ? sym.dig(1, 1, 1) : nil
        defs << [name, n[2], :let] if name
      end
    end
    defs
  end

  def calls_any?(tree, names)
    sexp_nodes(tree) do |n|
      next unless CALL_NODES.include?(n.first) || n.first == :var_ref

      ident = n.find { |c| c.is_a?(Array) && c.first == :@ident }
      return true if ident && names.include?(ident[1])
    end
    false
  end

  def files_using_always_ack(root)
    paths = Dir.glob(File.join(root, '{spec,lib}', '**', '*.rb'))
    found = []
    trees = {}
    paths.sort.each do |path|
      rel = path.delete_prefix("#{root}/")
      next if [SELF_REL, PROVIDER_REL].include?(rel)

      text = File.read(path)
      found << rel if text.match?(ALWAYS_ACK_PATTERN)
      tree = Ripper.sexp(text)
      next unless tree

      trees[rel] = tree
      found << rel if direct_hit?(tree)
    end

    defs = trees.transform_values { |t| helper_defs(t) }
    ack = trees.keys.to_h { |rel| [rel, defs[rel].select { |_, body, _| direct_hit?(body) }.map(&:first)] }
    loop do
      global = trees.keys.flat_map do |rel|
        defs[rel].select { |name, _, kind| ack[rel].include?(name) && (kind == :def || !rel.end_with?('_spec.rb')) }
                 .map(&:first)
      end
      changed = false
      trees.each do |rel, tree|
        visible = (global + ack[rel]).uniq
        defs[rel].each do |name, body, _|
          next if ack[rel].include?(name) || !calls_any?(body, visible)

          ack[rel] << name
          changed = true
        end
        next if found.include?(rel) || !calls_any?(tree, visible)

        found << rel
        changed = true
      end
      break unless changed
    end
    found.uniq.sort
  end

  let(:actual_usage) { files_using_always_ack(PACKAGE_ROOT) }

  it 'has a well-formed entry for every listed file' do
    allowlist.each do |e|
      expect(e['file'].to_s.strip).not_to be_empty
      expect(e['reason'].to_s.strip).not_to be_empty, "allowlist entry #{e['file']} has no reason"
      expect(VALID_CATEGORIES).to include(e['category']),
                                  "allowlist entry #{e['file']} has invalid category #{e['category'].inspect}"
    end
  end

  it 'stays under the MAX_ALLOWLIST_ENTRIES ratchet ceiling' do
    expect(allowlist.size).to be <= MAX_ALLOWLIST_ENTRIES,
                              "always_ack_allowlist.json grew to #{allowlist.size} entries, above the ceiling of " \
                              "#{MAX_ALLOWLIST_ENTRIES}. Lower the ceiling only when removing an entry; never " \
                              'raise it to admit a new one.'
  end

  it 'names only files that exist' do
    missing = allowlist.reject { |e| File.exist?(File.join(PACKAGE_ROOT, e['file'])) }
    expect(missing.map { |e| e['file'] }).to eq([]),
                                             'always_ack_allowlist.json names files that no longer exist; remove them'
  end

  it 'carries no stale entries' do
    stale = allowlist.select { |e| File.exist?(File.join(PACKAGE_ROOT, e['file'])) }
                     .map { |e| e['file'] }
                     .reject { |f| actual_usage.include?(f) }
    expect(stale).to eq([]),
                     'always_ack_allowlist.json has entries for files that no longer use an ' \
                     'always-ack escape hatch — remove them (the allowlist must only shrink)'
  end

  it 'governs every always-ack usage in spec/' do
    listed = allowlist.map { |e| e['file'] }
    unlisted = actual_usage - listed
    expect(unlisted).to eq([]),
                        "Unlisted always-ack MockProvider usage:\n  - #{unlisted.join("\n  - ")}\n" \
                        'Add an entry to always_ack_allowlist.json with a file, reason and ' \
                        "category (#{VALID_CATEGORIES.join(' | ')}), or fix the spec to run " \
                        'under the default validating provider instead.'
  end

  # F-0082: the scan used to be a per-file regex over spec/**/*_spec.rb. Each
  # fixture below opts out of broadcast validation without matching it. They
  # are written to a temp dir, never into spec/, so they cannot trip the real
  # gate.
  bypass_fixtures = {
    # constructor opt-out (AG-BUG-064)
    'spec/sdk/ctor_kwarg_spec.rb' =>
      "p = Runar::SDK::MockProvider.new(validate_broadcasts: false)\n",
    'spec/sdk/ctor_splat_spec.rb' =>
      "opts = { validate_broadcasts: false }\np = Runar::SDK::MockProvider.new(**opts)\n",
    'spec/sdk/ctor_rocket_spec.rb' =>
      "p = Runar::SDK::MockProvider.new(:validate_broadcasts => false)\n",
    # direct ivar write
    'spec/sdk/ivar_spec.rb' =>
      "p = Runar::SDK::MockProvider.new\np.instance_variable_set(:@validate_broadcasts, false)\n",
    'spec/sdk/ivar_string_spec.rb' =>
      "p = Runar::SDK::MockProvider.new\np.instance_variable_set('@validate_broadcasts', nil)\n",
    # aliasing the class
    'spec/sdk/alias_spec.rb' =>
      "MP = Runar::SDK::MockProvider\np = MP.always_ack\n",
    # dynamic access by name
    'spec/sdk/send_spec.rb' =>
      "p = Runar::SDK::MockProvider.send(:always_ack)\n",
    'spec/sdk/public_send_string_spec.rb' =>
      "p = Runar::SDK::MockProvider.public_send('always_ack')\n",
    # enable_broadcast_validation with anything but a literal true
    'spec/sdk/enable_var_spec.rb' =>
      "off = false\np = Runar::SDK::MockProvider.new\np.enable_broadcast_validation(off)\n",
    'spec/sdk/enable_nil_spec.rb' =>
      "p = Runar::SDK::MockProvider.new\np.enable_broadcast_validation nil\n",
    # subclassing
    'spec/sdk/subclass_spec.rb' =>
      "class Acking < Runar::SDK::MockProvider\n  def initialize\n    super(validate_broadcasts: false)\n  end\nend\n",
    # spec/support and other non-*_spec.rb files (AG-BUG-064)
    'spec/support/ack_helper.rb' =>
      "module AckHelper\n  def make_provider\n    Runar::SDK::MockProvider.new(validate_broadcasts: false)\n  end\nend\n",
    # a spec calling an always-ack helper defined in another file
    # (CL-GAP-263's setupContractAndDeploy shape) ...
    'spec/sdk/uses_helper_spec.rb' =>
      "RSpec.describe 'x' do\n  include AckHelper\n  it { make_provider }\nend\n",
    # ... and through a second hop
    'spec/support/relay.rb' =>
      "module Relay\n  def relay\n    make_provider\n  end\nend\n",
    'spec/sdk/uses_relay_spec.rb' =>
      "RSpec.describe 'y' do\n  it { relay }\nend\n"
  }

  # Negative controls: none of these opt out, so none may be flagged.
  clean_fixtures = {
    'spec/sdk/clean_spec.rb' =>
      "p = Runar::SDK::MockProvider.new\n" \
      "q = Runar::SDK::MockProvider.new(validate_broadcasts: true)\n" \
      "p.enable_broadcast_validation\n" \
      "p.enable_broadcast_validation(true)\n" \
      "# a comment naming always_ack_allowlist.json or validate_broadcasts is not a usage\n",
    'spec/support/clean_helper.rb' =>
      "module CleanHelper\n  def make_clean\n    Runar::SDK::MockProvider.new\n  end\nend\n",
    'spec/sdk/uses_clean_helper_spec.rb' =>
      "RSpec.describe 'z' do\n  it { make_clean }\nend\n"
  }

  it 'flags every bypass shape and no clean file (F-0082)' do
    Dir.mktmpdir do |root|
      bypass_fixtures.merge(clean_fixtures).each do |rel, body|
        path = File.join(root, rel)
        FileUtils.mkdir_p(File.dirname(path))
        File.write(path, body)
      end
      found = files_using_always_ack(root)
      expect(bypass_fixtures.keys.sort - found).to eq([]), 'always-ack bypass shapes the gate does not flag'
      expect(clean_fixtures.keys & found).to eq([]), 'clean files the gate wrongly flags'
    end
  end
end
