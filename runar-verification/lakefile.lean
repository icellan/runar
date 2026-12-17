import Lake
open Lake DSL

package «runar-verification» where
  leanOptions := #[
    ⟨`pp.unicode.fun, true⟩,
    ⟨`autoImplicit, false⟩
  ]

@[default_target]
lean_lib RunarVerification where
  roots := #[`RunarVerification]

lean_exe goldenLoad where
  root := `tests.GoldenLoad
  supportInterpreter := true

lean_exe roundtrip where
  root := `tests.Roundtrip
  supportInterpreter := true

lean_exe pipelineGolden where
  root := `tests.PipelineGolden
  supportInterpreter := true

lean_exe differential where
  root := `tests.Differential
  supportInterpreter := true

lean_exe pipelineConformance where
  root := `tests.PipelineConformance
  supportInterpreter := true

lean_exe typecheckSweep where
  root := `tests.TypeCheckSweep
  supportInterpreter := true

lean_exe wotsPlusKat where
  root := `tests.WotsPlusSpecKat
  supportInterpreter := true

lean_exe foldParity where
  root := `tests.FoldParity
  supportInterpreter := true

lean_exe runarVerify where
  root := `tests.RunarVerify
  supportInterpreter := true

lean_exe controlFlowVerify where
  root := `tests.ControlFlowVerify
  supportInterpreter := true

lean_exe frontendVerify where
  root := `tests.FrontendVerify
  supportInterpreter := true

lean_exe vmOracle where
  root := `tests.VmOracle
  supportInterpreter := true

lean_exe cryptoSpecKat where
  root := `tests.CryptoSpecKat
  supportInterpreter := true
