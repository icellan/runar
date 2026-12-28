package compiler

import "testing"

// Issue #123 — mode-aware codegen parity with the TypeScript reference tier.
// Golden scripts are the TS compiler's fold-OFF output; the Go tier must be
// byte-identical.

func counterOut(directive string) string {
	return `
  class Counter extends StatefulSmartContract {
    n: bigint;
    constructor(n: bigint) { super(n); this.n = n; }
    ` + directive + `
    public bump(): void { this.addOutput(1000n, this.n); }
  }
`
}

func fund(directive string) string {
	return `
  class Fund extends StatefulSmartContract {
    raised: bigint;
    constructor(raised: bigint) { super(raised); this.raised = raised; }
    ` + directive + `
    public pledge(amount: bigint): void { this.raised = this.raised + amount; }
  }
`
}

func compileOK(t *testing.T, src, fileName string) *CompileResult {
	t.Helper()
	r := CompileFromSourceStrWithResult(src, fileName, CompileOptions{DisableConstantFolding: true})
	if !r.Success {
		t.Fatalf("compile failed: %v", diagMessages(r))
	}
	return r
}

func abiSigHash(r *CompileResult, method string) *int {
	for _, m := range r.Artifact.ABI.Methods {
		if m.Name == method {
			return m.SigHashType
		}
	}
	return nil
}

// TS-reference golden scripts (fold-OFF). #180 / #213 (PR B): counterDefaultScript
// and fundAcpScript re-pinned to the TS tier's output with the _changePKH
// entry width gate; counterSingleScript has no change output and is unchanged.
const (
	counterDefaultScript = "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c7f82599d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758258947f778102e803785679016a7e7c58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e547a547a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa7b820128947f7701207f75877777"
	// N-038 (R64) re-pin: SINGLE commits only the same-index output, so the continuation hash drops the change segment and _changePKH/_changeAmount (-33 B).
	counterSingleScript  = "61ab7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686853798252947b7c7f8201299d517f75016a880261ab7c7e8869768254947f7701007e8101439d7601687f7782012c947f758258947f75820128947f77587f7c817c02e8035279547901447f7701247f75a85679016a7e7b58807e7c8201209d7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7eaa537a820128947f7701207f7587777777"
	// F-024 (R14) re-pin: +16 B for the injected _newAmount >= extractAmount(txPreimage) check; the check-stripped ANF re-emits the previous pin exactly.
	// D25 re-pin (TS dist, fold-OFF): a mutate-only contract maps ALL|ANYONECANPAY|FORKID to
	// SINGLE|ANYONECANPAY|FORKID (0xc3), so the change segment and its params drop out.
	fundAcpScript        = "61ab7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01c37e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c7f8201299d517f75016a880261ab7c7e8869768254947f7701007e8102c3009d7601687f7782012c947f758258947f75820128947f77587f7c817c78557a937b755279820134947f77587f758154797ca269527901447f7701247f75a87b757c58807c8201209d7e78537a7c7558806b5279016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e6c7c7eaa7c820128947f7701207f758777"
)

func TestSighashCodegen_DefaultEqualsExplicitAllForkID(t *testing.T) {
	dflt := compileOK(t, counterOut(""), "Counter.runar.ts")
	allExplicit := compileOK(t, counterOut("/** @sighash ALL|FORKID */"), "Counter.runar.ts")
	if dflt.ScriptHex != counterDefaultScript {
		t.Fatalf("default script != TS golden:\n got %s\nwant %s", dflt.ScriptHex, counterDefaultScript)
	}
	// ALL|FORKID must be byte-identical to no directive (and carry no ABI mode).
	if allExplicit.ScriptHex != dflt.ScriptHex {
		t.Fatalf("explicit ALL|FORKID diverges from default script")
	}
	if abiSigHash(allExplicit, "bump") != nil {
		t.Fatalf("explicit ALL|FORKID must omit ABI sigHashType")
	}
}

func TestSighashCodegen_SingleForkIDByteIdenticalToTS(t *testing.T) {
	single := compileOK(t, counterOut("/** @sighash SINGLE|FORKID */"), "Counter.runar.ts")
	if single.ScriptHex != counterSingleScript {
		t.Fatalf("SINGLE|FORKID script != TS golden:\n got %s\nwant %s", single.ScriptHex, counterSingleScript)
	}
	sig := abiSigHash(single, "bump")
	if sig == nil || *sig != 0x43 {
		t.Fatalf("ABI sigHashType = %v, want 0x43", sig)
	}
}

func TestSighashCodegen_AnyoneCanPayByteIdenticalToTS(t *testing.T) {
	acp := compileOK(t, fund("/** @sighash ALL|ANYONECANPAY|FORKID */"), "Fund.runar.ts")
	if acp.ScriptHex != fundAcpScript {
		t.Fatalf("ANYONECANPAY script != TS golden:\n got %s\nwant %s", acp.ScriptHex, fundAcpScript)
	}
	// D25: pledge is mutate-only, so ALL|ANYONECANPAY becomes SINGLE|ANYONECANPAY.
	sig := abiSigHash(acp, "pledge")
	if sig == nil || *sig != 0xc3 {
		t.Fatalf("ABI sigHashType = %v, want 0xc3", sig)
	}
}

func TestSighashCodegen_DefaultHasNoAbiMode(t *testing.T) {
	// D25: an addOutput body, because a mutate-only contract defaults to
	// SINGLE (fund("") now carries 0x43).
	dflt := compileOK(t, counterOut(""), "Counter.runar.ts")
	if abiSigHash(dflt, "bump") != nil {
		t.Fatalf("default method must omit ABI sigHashType")
	}
}
