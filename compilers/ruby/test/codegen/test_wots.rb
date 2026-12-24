# frozen_string_literal: true

require 'digest'
require_relative 'codegen_helper'
require 'runar_compiler/codegen/wots'

# Unit-vector test for the Ruby WOTS+ codegen. `verifyWOTS` lowers to a
# fully-unrolled chain-walk over WOTS_LEN positions, each running the
# F-function (a 1-block SHA-256). The test compiles a stub contract and
# asserts the emitted ASM contains the hallmark of that loop.

class TestWotsCodegen < Minitest::Test
  include CodegenTestHelpers

  # Frozen pre-extraction baseline captured against
  # `RunarCompiler::Codegen::SLHDSA.emit_verify_wots` BEFORE the WOTS+ helpers
  # were extracted into `RunarCompiler::Codegen::WOTS`. Any drift in the
  # post-extraction `WOTS.emit_verify_wots` opcode stream will trip both the
  # length and the Marshal.dump SHA-256 fingerprint.
  # R-135: +3 ops for the exact-signature-length gate (OP_SIZE, push 2144,
  # OP_EQUALVERIFY). 5438 -> 5441, and the Marshal fingerprint moves with it.
  # F-0015: the `if` ops now carry their then-arm under `:then` instead of
  # `:then_ops`. Marshal.dump includes hash KEY names, so the fingerprint moves
  # (4f1afcab... -> fe9f7091...) although no op, operand or order changed: the
  # new value equals the old op stream with only that key renamed in place, and
  # the op count stays 5441.
  WOTS_VERIFY_OPS_LENGTH       = 5441
  WOTS_VERIFY_OPS_FINGERPRINT  = 'fe9f7091aa7f7fa10a69e4ce330902169d52bd05e99659513080bc2c8ad5629a'

  def test_verify_wots_emits_unrolled_chain
    source = <<~TS
      import { SmartContract, assert, verifyWOTS } from 'runar-lang';
      import type { ByteString } from 'runar-lang';

      class WotsVerifyTest extends SmartContract {
        readonly pkRoot: ByteString;

        constructor(pkRoot: ByteString) {
          super(pkRoot);
          this.pkRoot = pkRoot;
        }

        public verify(message: ByteString, signature: ByteString) {
          assert(verifyWOTS(message, signature, this.pkRoot));
        }
      }
    TS

    artifact = compile_ts_source(source, 'WotsVerifyTest.runar.ts')
    assert_equal 'WotsVerifyTest', artifact.contract_name
    assert artifact.script.length.positive?

    asm = artifact.asm
    # WOTS+ verification is dominated by SHA-256 calls inside the chain.
    assert_includes asm, 'OP_SHA256'

    # WOTS+ scripts are large — comments in `compilers/ruby/lib/runar_compiler/codegen`
    # peg the verifyWOTS script at ~10 KB.
    assert_operator artifact.script.length / 2, :>, 5_000,
                    'verifyWOTS should produce a ≥5 KB script'
  end

  # Probe specifically for the WOTS+ extraction (audit GAP-002):
  # - WOTS lives in its own module, not inside SLHDSA.
  # - The byte stream emitted by the standalone entry point is byte-identical
  #   to the pre-extraction baseline.
  def test_wots_module_extracted_from_slh_dsa
    assert RunarCompiler::Codegen.const_defined?(:WOTS),
           'expected RunarCompiler::Codegen::WOTS to exist after extraction'
    assert RunarCompiler::Codegen::WOTS.respond_to?(:emit_verify_wots),
           'expected WOTS.emit_verify_wots to be the public entry point'

    ops = []
    emit = ->(op) { ops << op }
    RunarCompiler::Codegen::WOTS.emit_verify_wots(emit)

    assert_equal WOTS_VERIFY_OPS_LENGTH, ops.length,
                 'WOTS.emit_verify_wots must emit the same number of ops as pre-extraction'
    assert_equal WOTS_VERIFY_OPS_FINGERPRINT,
                 Digest::SHA256.hexdigest(Marshal.dump(ops)),
                 'WOTS.emit_verify_wots opcode fingerprint must match the pre-extraction baseline'
  end

  # F-0015: the WOTS+ emitter built its `if` StackOps under the key `:then_ops`,
  # while Codegen.emit (emit.rb `emit_ops`) and the Stack-IR serializer in
  # compiler.rb read only `:then`. The production pipeline hid this because the
  # peephole pass (optimizer.rb) rewrites `:then_ops` to `:then` before emit.
  # Emitting the UN-optimized ops -- what any direct Codegen.emit_method caller
  # does -- silently dropped every then-arm: all 67 * 15 = 1005 `OP_1SUB`
  # "skip this hash step, digit--" arms vanished, leaving `OP_IF OP_ELSE ...`.
  #
  # Proves: un-optimized emission of verifyWOTS keeps every then-arm, no
  # StackOp carries the unread `:then_ops` key, and the un-optimized bytes equal
  # the peephole-optimized bytes (the peephole has nothing to rewrite here, so
  # the two paths must agree).
  # Does NOT prove: that the script verifies a real WOTS+ signature (no VM run),
  # nor cross-tier parity of un-optimized output.
  def test_unoptimized_emit_keeps_every_then_arm
    require 'runar_compiler/codegen/emit'
    require 'runar_compiler/codegen/optimizer'
    ops = []
    RunarCompiler::Codegen::WOTS.emit_verify_wots(->(op) { ops << op })

    raw_hex = RunarCompiler::Codegen.emit_method({ name: 't', ops: ops }).script_hex
    ifs, empty = if_arm_census(raw_hex)
    assert_equal 67 * 15, ifs, 'expected one OP_IF per (chain, hash step)'
    assert_equal 0, empty, "#{empty} of #{ifs} OP_IF then-arms were emitted empty (OP_1SUB dropped)"

    refute_includes stack_op_keys(ops), :then_ops,
                    'WOTS if-ops must use :then, the only key emit.rb and the serializer read'

    optimized = RunarCompiler::Codegen.optimize_stack_ops(ops)
    opt_hex = RunarCompiler::Codegen.emit_method({ name: 't', ops: optimized }).script_hex
    assert_equal Digest::SHA256.hexdigest(opt_hex), Digest::SHA256.hexdigest(raw_hex),
                 'un-optimized WOTS emission must equal the peephole-optimized emission'
  end
end
