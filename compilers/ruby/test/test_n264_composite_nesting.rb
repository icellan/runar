# frozen_string_literal: true

# N-264: call depth x nesting must not overflow the host stack.
#
# Private methods are inlined at every call site, so F-213's per-method nesting
# bound (128) and N-180's call-depth bound (128) compose multiplicatively: a
# chain of D helpers that each call the next under K nested ifs is D*K nested
# ifs after inlining. This tier raised SystemStackError at D=16 x 120 (stack
# lowering recursed once per nested if). User decision R106: lower
# iteratively, with an explicit work stack.
#
# The source is remediation-logs/N-180/compgen.py's shape. The pinned digests
# are sha256 of the script hex Go printed for the same
# source (at c23deb24d, after the X-0004/X-0005 re-pin): goroutine stacks grow, so Go
# compiled every depth, and its D=8 output was byte-identical to all six other
# tiers'.
#
# Proves: this tier compiles D=32 x 120 (3,840 nested ifs) and the deepest
# admissible chain D=127 x 120, byte-identical to Go.
# Does not prove: the other tiers (conformance/negatives/
# n264-composite-nesting-parity.test.ts drives all seven CLIs), nor that Go's
# deep output is right beyond agreeing with every tier at D=8.

require_relative 'test_helper'
require 'digest'
require 'tmpdir'

class N264CompositeNestingTest < Minitest::Test
  GO_DIGEST = {
    # N-216 (2026-10-21): re-pinned to the post-fix Go output (D=32: 30586 -> 30525 B, D=127: 121406 -> 121155 B); the opcode diff vs the 5b75534ec pin is only the branch-reconcile `<k> OP_ROLL` -> OP_SWAP / OP_ROT folds.
    # X-0004/X-0005 (c23deb24d) re-pin: inlined helpers no longer share the caller's stack namespace (x, r, tN collide); D=8 7629 -> 7615 B, D=32 30525 -> 30463 B, D=127 121155 -> 120903 B; the opcode diff is residue-cleanup placement only (ROT/DROP/NIP/DUP); Go, Rust and TS moved identically, and old and new scripts execute as the source on @bsv/sdk Spend. Regenerate: build compilers/go, then `runar-go --source compDk120.runar.ts --hex | tr -d '\n' | shasum -a 256`, with comp(D, 120) as the n264 tests generate it.
    # Restoring the caller's own bindings after an inlined call re-pins it: D=8 7615 -> 7592 B, D=32 30463 -> 30368 B, D=127 120903 -> 120523 B; the new scripts execute as the source on @bsv/sdk Spend.
    32 => '87e116949a48159665604885703cae31d96429dac4ba6870a20f2f9f3edfff6a',
    127 => '47f47568d2ce2d7968d9c8feafb76d25a6cd6771f8fec1b9b697201197c7f827'
  }.freeze

  # remediation-logs/N-180/compgen.py, verbatim.
  def comp(d, k)
    body = lambda do |i|
      s = +"  let r: bigint = x;\n"
      k.times { |j| s << "  if (x > #{j}n) {\n" }
      s << "  r = this.m#{i + 1}(x);\n" << ("  }\n" * k)
      s << "  return r;\n"
    end
    ms = (0...d).map { |i| " private m#{i}(x: bigint): bigint {\n#{body.call(i)} }\n" }.join
    "import { SmartContract, assert } from 'runar-lang';\nclass P extends SmartContract {\n readonly t: bigint;\n constructor(t: bigint) { super(t); this.t = t; }\n" \
      "#{ms} private m#{d}(x: bigint): bigint { return x; }\n public verify(a: bigint) { assert(this.m0(a) == this.t); }\n}\n"
  end

  def compile_digest(d)
    Dir.mktmpdir do |dir|
      path = File.join(dir, "comp#{d}k120.runar.ts")
      File.write(path, comp(d, 120))
      Digest::SHA256.hexdigest(RunarCompiler.compile_from_source(path).script)
    end
  end

  def test_d32_x_120_compiles_byte_identical_to_go
    assert_equal GO_DIGEST[32], compile_digest(32)
  end

  def test_d127_x_120_compiles_byte_identical_to_go
    assert_equal GO_DIGEST[127], compile_digest(127)
  end
end
