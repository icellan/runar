import RunarVerification.Stack.Peephole.Defs
import RunarVerification.Stack.Peephole.Core
import RunarVerification.Stack.Peephole.Extended
import RunarVerification.Stack.Peephole.FlatAndShapes

/-!
# Stack IR — Peephole Optimizer (Umbrella Re-Export)

Re-exports:
* `RunarVerification.Stack.Peephole.Defs` — executable rules & kernel-proved `@[csimp]` twins
* `RunarVerification.Stack.Peephole.Core` — `noIfOp`, `wellTypedRun`, rules 1–11 soundness
* `RunarVerification.Stack.Peephole.Extended` — rules 12–20 & post/rollPick fold proofs
* `RunarVerification.Stack.Peephole.FlatAndShapes` — `peepholePassAllFlat_sound`, chainFold, arith/mathByte/ifOp shape bridges
-/
