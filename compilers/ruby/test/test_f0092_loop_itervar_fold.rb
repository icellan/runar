# frozen_string_literal: true

require_relative "test_helper"
require "runar_compiler/compiler"
require "runar_compiler/ir/loader"

# F-0092: a loop's iteration variable shadows an outer constant in the folder.
#
# Hand-built ANF: outer `one = 1`, `i = 99`, then a 5-lap loop with
# iterVar "i" whose body reads `i` bare (`t3 = i * one`). Stack lowering
# resolves that read to the per-iteration slot, so the unfolded script sums
# 5*start + (0+1+2+3+4); on the ScriptVM it accepts start=-2 against
# expectedSum=0 and rejects start=-99. Before the fix the folder rewrote `t3`
# to the outer 99 and the folded script accepted start=-99 instead.
#
# Proves: the fold leaves the iterVar read alone, and folded bytes equal
# unfolded bytes. Does NOT prove source can reach this shape: the ANF lowerer
# alpha-renames a loop variable that reuses an enclosing name (N-046).
class TestF0092LoopIterVarFold < Minitest::Test
  IR_JSON = '{"contractName":"IterShadow","methods":[{"body":[{"name":"t0","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t1","value":{"args":["t0"],"func":"super","kind":"call"}},{"name":"t2","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t3","value":{"kind":"update_prop","name":"expectedSum","value":"t2"}}],"isPublic":false,"name":"constructor","params":[{"name":"expectedSum","type":"bigint"}]},{"body":[{"name":"one","value":{"kind":"load_const","value":1}},{"name":"i","value":{"kind":"load_const","value":99}},{"name":"t0","value":{"kind":"load_const","value":0}},{"name":"sum","value":{"kind":"load_const","value":"@ref:t0"}},{"name":"t5","value":{"body":[{"name":"t1","value":{"kind":"load_param","name":"start"}},{"name":"t2","value":{"kind":"bin_op","left":"sum","op":"+","right":"t1"}},{"name":"t3","value":{"kind":"bin_op","op":"*","left":"i","right":"one"}},{"name":"t4","value":{"kind":"bin_op","left":"t2","op":"+","right":"t3"}},{"name":"sum","value":{"kind":"load_const","value":"@ref:t4"}}],"count":5,"iterVar":"i","kind":"loop","start":0,"step":1}},{"name":"t6","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t7","value":{"kind":"bin_op","left":"sum","op":"===","right":"t6"}},{"name":"t8","value":{"kind":"assert","value":"t7"}}],"isPublic":true,"name":"verify","params":[{"name":"start","type":"bigint"}]}],"parentClass":"SmartContract","properties":[{"name":"expectedSum","readonly":true,"type":"bigint"}]}'

  OFF_HEX = "510163000054797b7c937c53799593775153797b7c937c527995935253797b7c937c" \
            "527995935353797b7c937c5279959354537a7b7c937c7b9593009c"

  def folded
    RunarCompiler.send(:_fold_constants, RunarCompiler::IR.load_ir(IR_JSON))
  end

  def test_fold_leaves_iter_var_read_unfolded
    verify = folded.methods.find { |m| m.name == "verify" }
    loop_v = verify.body.find { |b| b.value.kind == "loop" }.value
    assert_equal "bin_op", loop_v.body.find { |b| b.name == "t3" }.value.kind
  end

  def test_fold_on_bytes_equal_fold_off_bytes
    off = RunarCompiler.compile_from_program(RunarCompiler::IR.load_ir(IR_JSON), disable_constant_folding: true).script
    on = RunarCompiler.compile_from_program(folded, disable_constant_folding: true).script
    assert_equal OFF_HEX, off
    assert_equal off, on
  end
end
