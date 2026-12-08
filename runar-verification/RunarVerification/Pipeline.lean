import RunarVerification.Pipeline.Defs
import RunarVerification.Pipeline.Foundation
import RunarVerification.Pipeline.Counterexamples
import RunarVerification.Pipeline.ConsumeArithUpdate
import RunarVerification.Pipeline.ConsumeCryptoStateful
import RunarVerification.Pipeline.Omnibus

/-!
# RunarVerification/Pipeline.lean (Umbrella Re-Export)

Sharded into parallelizable sub-modules under `RunarVerification/Pipeline/` for multi-core Lake
builds. Re-exports all shards so existing callers see the identical surface.
-/
