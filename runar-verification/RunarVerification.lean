import RunarVerification.ANF.Syntax
import RunarVerification.ANF.Json
import RunarVerification.ANF.WF
import RunarVerification.ANF.Typed
import RunarVerification.ANF.TypeCheck
import RunarVerification.ANF.Eval
import RunarVerification.ANF.Eval.Stateful
import RunarVerification.Crypto.Secp256k1
import RunarVerification.Crypto.NistEC
import RunarVerification.Crypto.WotsPlusSpec
import RunarVerification.Crypto.Spec
import RunarVerification.Stack.Syntax
import RunarVerification.Stack.Eval
import RunarVerification.Stack.Accept
import RunarVerification.Stack.Lower
import RunarVerification.Stack.Sim
import RunarVerification.Stack.Agrees
import RunarVerification.ANF.WellTyped
import RunarVerification.ANF.EntryModel
import RunarVerification.ANF.EntryDischarge
import RunarVerification.Stack.AgreesA3
import RunarVerification.Stack.AgreesA4
import RunarVerification.Stack.AgreesA5
import RunarVerification.Stack.AgreesA6
import RunarVerification.Stack.AgreesA7
import RunarVerification.Stack.AgreesA8
import RunarVerification.Stack.AgreesD1
import RunarVerification.Stack.AgreesD2
import RunarVerification.Stack.AgreesCrypto
import RunarVerification.Stack.AgreesHashCall
import RunarVerification.Stack.AgreesCat
import RunarVerification.Stack.AgreesStateful
import RunarVerification.Stack.AgreesEC
import RunarVerification.Stack.OutputTrace
import RunarVerification.Stack.Peephole
import RunarVerification.Stack.TxContext
import RunarVerification.Stack.StatefulBridge
import RunarVerification.Stack.NumEncoding
import RunarVerification.Stack.BabyBear
import RunarVerification.Stack.Blake3
import RunarVerification.Stack.Merkle
import RunarVerification.Stack.Ec
import RunarVerification.Stack.HashOps
import RunarVerification.Stack.P256P384
import RunarVerification.Stack.Rabin
import RunarVerification.Stack.SlhDsa
import RunarVerification.Stack.Wots
import RunarVerification.Stack.WotsPlus
import RunarVerification.Stack.WotsPlusProof
import RunarVerification.Stack.WotsPlusEndToEnd
import RunarVerification.Stack.WotsPlusCompile
import RunarVerification.Script.Syntax
import RunarVerification.Script.Eval
import RunarVerification.Script.Emit
import RunarVerification.Script.EmitCorrect
import RunarVerification.Script.Parse
import RunarVerification.Pipeline
import RunarVerification.Stack.SighashFlagGuard
import RunarVerification.Stack.BindingVariantGuard
import RunarVerification.Script.LoopParse
import RunarVerification.Stack.AgreesLoopBridge
import RunarVerification.Stack.AgreesLoopParsed
import RunarVerification.Stack.AgreesLoopParametric
import RunarVerification.Stack.AgreesLoopAccept
import RunarVerification.Stack.AgreesLoopCountGeneric
import RunarVerification.Stack.AgreesLoopWholeMethod
import RunarVerification.OmnibusLoop
import RunarVerification.Stack.CompSim.StatefulEmit
import RunarVerification.Stack.CompSim.StatefulCore
import RunarVerification.Stack.CompSim.StatefulOutputs
import RunarVerification.Stack.CompSim.StatefulSim
import RunarVerification.Stack.CompSim.StatefulHelpers
import RunarVerification.Stack.CompSim.StatefulMath
import RunarVerification.Stack.CompSim.TrackerSim
import RunarVerification.Stack.CompSim.BabyBearProof
import RunarVerification.Stack.CompSim.WotsProof
import RunarVerification.Stack.CompSim.Word32Sim
import RunarVerification.Stack.CompSim.Blake3Proof
import RunarVerification.Stack.CompSim.Sha256Proof
import RunarVerification.Stack.CompSim.CryptoDispatch
import RunarVerification.Stack.CompSim.StatefulCrypto
import RunarVerification.Stack.CompSim.StatefulIf
import RunarVerification.Stack.CompSim.StatefulBody
import RunarVerification.Stack.CompSim.StatefulEndToEnd
import RunarVerification.Stack.CompSim.PushTxProof
import RunarVerification.Stack.CompSim.StatefulDispatch
import RunarVerification.Stack.CompSim.EndToEnd
import RunarVerification.AxiomAuditCmd

/-!
# RunarVerification

Public surface of the `runar-verification` package. Re-exports every
ANF, Stack, Script, and Pipeline module so consumers can `import
RunarVerification` and get the full surface: syntax, well-formedness,
typing, evaluation, lowering, peephole, emission, and end-to-end
pipeline.
-/
