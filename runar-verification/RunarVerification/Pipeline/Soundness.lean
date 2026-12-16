import RunarVerification.Pipeline.Defs
import RunarVerification.Script.Parse
import RunarVerification.ANF.Eval.Defs

/-!
# Pipeline Soundness Primitives

Minimal shared definitions and single-public-method shape lemma bridging
`Pipeline.Defs` (`compileSafe`, `peepholeProgram`) with the compositional
simulation theorems in `Stack/CompSim/`, `ANF/ConstantFoldEndToEnd`,
`Stack/WotsPlusEndToEnd`, and `Frontend/LowerProof`.
-/

namespace RunarVerification.Pipeline

open RunarVerification.Stack

/-- Single-method body transformation performed by `peepholeProgram`. -/
def peepholeMethodOps (ops : List StackOp) : List StackOp :=
  Peephole.peepholeRollPickFold
    (Peephole.peepholeChainFold
      (Peephole.peepholePostFold
        (Peephole.peepholePassAll ops)))

namespace Soundness

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script

/-- Parse raw Bitcoin Script bytes and execute the parsed opcodes on `initialStack`. -/
def runParsedBytes (bytes : ByteArray) (initialStack : StackState) :
    EvalResult StackState :=
  match Parse.parseScript bytes with
  | .ok parsedOps => runOps parsedOps initialStack
  | .error e => .error (.unsupported s!"parse error: {repr e}")

/-- The post-peephole single public method: the lowered ANF method `anfM`,
with its ops rewritten by `peepholeMethodOps`. -/
def peepholedLoweredMethod (p : ANFProgram) (anfM : ANFMethod) : StackMethod :=
  let loweredM := Lower.lowerMethod p.methods p.properties anfM
  { loweredM with ops := peepholeMethodOps loweredM.ops }

/-- Given that `anfM` is the unique public ANF method and its name is not the
reserved `"constructor"`, the post-peephole program has exactly one public
method (`peepholedLoweredMethod p anfM`) and that method's ops are exactly the
peephole-rewritten lowered body of `anfM`. -/
theorem peepholeProgram_single_public_shape
    (p : ANFProgram) (anfM : ANFMethod)
    (hFilter : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor") :
    Emit.publicMethodsOf (peepholeProgram (Lower.lower p))
        = [peepholedLoweredMethod p anfM]
      ∧ (peepholeProgram (Lower.lower p)).bodyOf anfM.name
          = (peepholedLoweredMethod p anfM).ops := by
  have hLowMethods :
      (Lower.lower p).methods
        = [Lower.lowerMethod p.methods p.properties anfM] := by
    show (p.methods.filter (·.isPublic)).map
        (Lower.lowerMethod p.methods p.properties) = _
    rw [hFilter]; rfl
  have hPeepMethods :
      (peepholeProgram (Lower.lower p)).methods
        = [peepholedLoweredMethod p anfM] := by
    show (Lower.lower p).methods.map
        (fun mm => { mm with ops := peepholeMethodOps mm.ops }) = _
    rw [hLowMethods]; rfl
  have hPubName : (peepholedLoweredMethod p anfM).name = anfM.name :=
    Lower.lowerMethod_name p.methods p.properties anfM
  have hIsPublic : Emit.isPublicStackMethod (peepholedLoweredMethod p anfM) = true := by
    unfold Emit.isPublicStackMethod
    rw [hPubName]
    exact bne_iff_ne.mpr hName
  refine ⟨?_, ?_⟩
  · unfold Emit.publicMethodsOf
    rw [hPeepMethods]
    simp only [List.filter, hIsPublic]
  · unfold StackProgram.bodyOf StackProgram.findMethod
    rw [hPeepMethods]
    simp only [List.find?, hPubName, beq_self_eq_true]

end Soundness
end RunarVerification.Pipeline
