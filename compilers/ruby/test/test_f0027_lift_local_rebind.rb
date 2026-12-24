# frozen_string_literal: true

# F-0027 -- the branch lift must not drop a LOCAL reassigned inside a lifted arm.
#
# `_lift_branch_update_props` flattens an if/else chain whose arms each end in
# a property write, copying every arm's prefix bindings under FRESH temp names.
# A local reassigned inside an arm (`k = p + 5n`) is a prefix binding named
# `k`; once renamed it no longer rebinds `k`, and the `if` the lift replaces
# declared no results, so code after the chain read the pre-branch value on
# every path (a guard bypass in `step`, an unspendable `step2`).
#
# The fix refuses to lift an arm whose prefix binds anything but a compiler
# temp, so the `if` survives and merges the local like any other.
#
# What this proves: in this tier's ANF, each method below still carries a
# binding NAMED after its reassigned local inside an arm of a surviving `if`
# (before the fix there was none: the rebind had become an anonymous temp),
# and a chain with no such rebind is still lifted.
# What it does NOT prove: that the script executes correctly. That is
# packages/runar-testing/src/__tests__/f0027-lift-drops-local-rebind-vm.test.ts
# for the TS tier, with cross-tier byte identity carrying it here.
#
# The compiler is invoked via subprocess for the same reason as
# test_branch_lift_then_arm.rb: the Ruby compiler's TS and Ruby parsers share
# a constant namespace, so running them in-process corrupts tokenization.

require 'json'
require 'open3'
require 'tmpdir'
require_relative 'test_helper'

class F0027LiftLocalRebindTest < Minitest::Test
  RUBY_COMPILER_DIR = File.expand_path('..', __dir__)
  RUBY_CLI = File.join(RUBY_COMPILER_DIR, 'bin/runar-compiler-ruby')

  LIFT3 = <<~TS
    class Lift3 extends StatefulSmartContract {
      a: bigint;
      constructor(a: bigint) { super(a); this.a = a; }

      public step(c: bigint, p: bigint, want: bigint) {
        let k = p;
        if (c === 0n) {
          k = p + 5n;
          this.a = 1n;
        } else {
          this.a = 2n;
        }
        assert(k === want);
      }

      public step2(c: bigint) {
        let ok = false;
        if (c === 0n) {
          ok = true;
          this.a = 1n;
        } else {
          ok = true;
          this.a = 2n;
        }
        assert(ok);
      }

      public step3(c: bigint, p: bigint, want: bigint) {
        let k = p;
        if (c === 0n) {
          this.a = 1n;
        } else {
          k = p + 7n;
          if (c === 1n) {
            this.a = 2n;
          } else {
            this.a = 3n;
          }
        }
        assert(k === want);
      }

      public step4(c: bigint, p: bigint, want: bigint) {
        let k = p;
        if (c === 0n) {
          this.a = 1n;
        } else if (c === 1n) {
          k = p + 7n;
          this.a = 2n;
        } else {
          this.a = 3n;
        }
        assert(k === want);
      }

      public pure(c: bigint) {
        if (c === 0n) {
          this.a = 1n;
        } else {
          this.a = 2n;
        }
      }
    }
  TS

  def bodies
    @bodies ||= Dir.mktmpdir do |dir|
      path = File.join(dir, 'Lift3.runar.ts')
      File.write(path, LIFT3)

      stdout, stderr, status = Open3.capture3(
        RbConfig.ruby, RUBY_CLI,
        '--source', path, '--emit-ir', '--disable-constant-folding'
      )
      assert status.success?, "compiler exited #{status.exitstatus}: #{stderr}"

      JSON.parse(stdout)['methods'].each_with_object({}) { |m, h| h[m['name']] = m['body'] }
    end
  end

  # Whether any `if` arm in +bindings+ (at any depth) holds a binding called +name+.
  def arm_binds?(bindings, name, in_arm)
    bindings.any? do |b|
      next true if in_arm && b['name'] == name
      next false unless b['value']['kind'] == 'if'

      arm_binds?(b['value']['then'] || [], name, true) ||
        arm_binds?(b['value']['else'] || [], name, true)
    end
  end

  def test_lift_keeps_local_reassigned_in_arm
    [%w[step k], %w[step2 ok], %w[step3 k], %w[step4 k]].each do |method, local|
      assert arm_binds?(bodies.fetch(method), local, false),
             "#{method}: no `if` arm rebinds local '#{local}' -- the branch lift renamed the " \
             'reassignment to a temp, so code after the chain reads the stale value'
    end
  end

  # Control: a chain whose arms bind only temps is still flattened into a
  # top-level update_prop fed by an `if`.
  def test_lift_still_fires_without_a_local_rebind
    body = bodies.fetch('pure')
    by_name = body.each_with_object({}) { |b, h| h[b['name']] = b['value'] }
    lifted = body.any? do |b|
      b['value']['kind'] == 'update_prop' && by_name.dig(b['value']['value'], 'kind') == 'if'
    end
    assert lifted, 'pure: the chain was not lifted (no top-level update_prop fed by an `if`)'
  end
end
