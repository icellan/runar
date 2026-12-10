# frozen_string_literal: true

# Issue #260: a merged local rebound before an `if` read its DEAD older value
# after the `if`, pinned to the fixed TS reference compiler's script.
#
# Mirrors packages/runar-testing/src/__tests__/i260-shadowed-merged-local-vm.test.ts.
#
# `let s = '30'; ...; s = num2bin(...)` leaves the dead '30' slot on the parent
# stack beneath the live `s`. After OP_ENDIF the declared-results reconcile
# drops the live pre-`if` `s`, and the #149 sink then lifted every crossed slot
# over the result block -- including the dead same-named `s`, which shadowed
# the result: `assert(s === expected)` compared against '30'. Silent, fold on
# and off.
#
#   oneIf   `s` declared before `m`
#   mFirst  `m` declared before `s`
#
# Fix: when a result's name is held in >= 2 parent slots, the reconcile restores
# the pre-`if` layout with each stale slot replaced in place by its result, and
# always asserts each result is the shallowest slot of its name.

require_relative "test_helper"

require "tmpdir"
require "runar_compiler/compiler"

class TestI260ShadowedMergedLocal < Minitest::Test
  ONE_IF = <<~SRC
    import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';

    class I260_oneIf extends SmartContract {
      readonly k: bigint;
      constructor(k: bigint) { super(k); this.k = k; }
      public v(n: bigint, expected: ByteString) {
        let s: ByteString = '30';
        let m: bigint = n / 10n;
        s = num2bin(48n + (n % 10n), 1n);
        if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
        assert(s === expected);
      }
    }
  SRC

  M_FIRST = <<~SRC
    import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';

    class I260_mFirst extends SmartContract {
      readonly k: bigint;
      constructor(k: bigint) { super(k); this.k = k; }
      public v(n: bigint, expected: ByteString) {
        let m: bigint = n / 10n;
        let s: ByteString = '30';
        s = num2bin(48n + (n % 10n), 1n);
        if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
        assert(s === expected);
      }
    }
  SRC

  # The fixed TS compiler's output; identical fold on and off.
  TS_SCRIPT = {
    "oneIf" =>
      "013052795a960130547a5a979351800052797ca06301305a53797c97935180787e5a53797c966e7b757b756776527968537a757b757c537a877777",
    "mFirst" =>
      "785a9601300130547a5a979351800053797ca06301305a54797c97935180787e5a54797c966e7b757b756776537968547a757b757b7b537a877777"
  }.freeze

  def compile_script_hex(file_name, source, disable_constant_folding)
    Dir.mktmpdir do |dir|
      path = File.join(dir, file_name)
      File.write(path, source)
      artifact = RunarCompiler.compile_from_source(
        path, disable_constant_folding: disable_constant_folding
      )
      artifact.script
    end
  end

  def test_shadowed_merged_local_matches_ts
    cases = [
      ["oneIf", "I260_oneIf.runar.ts", ONE_IF],
      ["mFirst", "I260_mFirst.runar.ts", M_FIRST]
    ]
    cases.each do |label, file_name, source|
      [false, true].each do |disable|
        assert_equal TS_SCRIPT.fetch(label), compile_script_hex(file_name, source, disable),
                     "#{label} (fold #{disable ? 'off' : 'on'}): script hex diverged from the TS reference"
      end
    end
  end
end
