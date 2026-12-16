import RunarVerification.Pipeline.Defs
import RunarVerification.Pipeline.Soundness

/-!
# Pipeline Umbrella Module

Re-exports the executable compiler pipeline (`Pipeline.Defs`) and the minimal
parsed-byte soundness definitions (`Pipeline.Soundness`). Full end-to-end
verification theorems live in `Stack/CompSim/EndToEnd.lean`,
`ANF/ConstantFoldEndToEnd.lean`, and `Frontend/LowerProof.lean`.
-/
