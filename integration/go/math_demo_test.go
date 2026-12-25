//go:build integration

package integration

import (
	"fmt"
	"strings"
	"testing"

	"runar-integration/helpers"

	runar "github.com/icellan/runar/packages/runar-go"
)

func setupMathDemo(t *testing.T, initialResult int64) (*runar.RunarContract, *helpers.BatchRPCProvider, runar.Signer) {
	t.Helper()
	artifact, err := helpers.CompileToSDKArtifact(
		"examples/ts/math-demo/MathDemo.runar.ts",
		map[string]interface{}{},
	)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("MathDemo script: %d bytes", len(artifact.Script)/2)

	contract := runar.NewRunarContract(artifact, []interface{}{int64(initialResult)})

	wallet := helpers.NewWallet()
	helpers.RPCCall("importaddress", wallet.Address, "", false)
	_, err = helpers.FundWallet(wallet, 1.0)
	if err != nil {
		t.Fatalf("fund: %v", err)
	}

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer, err := helpers.SDKSignerFromWallet(wallet)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	deployTxid, _, err := contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: 10000})
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	t.Logf("deployed: %s", deployTxid)

	return contract, provider, signer
}

func TestMathDemo_Deploy(t *testing.T) {
	contract, _, _ := setupMathDemo(t, 1000)
	utxo := contract.GetCurrentUtxo()
	if utxo == nil {
		t.Fatalf("no UTXO after deploy")
	}
	t.Logf("deployed with value=1000")
}

func TestMathDemo_DivideByZero_Rejected(t *testing.T) {
	contract, provider, signer := setupMathDemo(t, 100)

	// This spend never reaches the node: the SDK's ANF interpreter aborts on a
	// zero divisor exactly as OP_DIV does on chain, and the SDK refuses to
	// build a transaction whose method body it cannot evaluate (NEW-006) -- as
	// in the Rust and Zig suites. Assert THAT refusal and that nothing was
	// broadcast; a bare `err == nil` check also passed on an accepted tx whose
	// confirming mine failed (GK-BUG-004).
	before := provider.BroadcastAttempts
	_, _, err := contract.Call("divideBy", []interface{}{int64(0)}, provider, signer, &runar.CallOptions{
		NewState: map[string]interface{}{"value": int64(0)},
	})
	if err == nil {
		t.Fatalf("expected divide by zero to be rejected, but it succeeded")
	}
	if provider.BroadcastAttempts != before {
		t.Fatalf("divide by zero reached the node (broadcasts %d -> %d); expected the SDK to refuse it: %v",
			before, provider.BroadcastAttempts, err)
	}
	if !strings.Contains(err.Error(), "the ANF interpreter could not evaluate") ||
		!strings.Contains(err.Error(), "division by zero") {
		t.Fatalf("divide by zero refused for another reason: %v", err)
	}
	t.Logf("correctly refused by the SDK: %v", err)
}

func TestMathDemo_WrongState_Rejected(t *testing.T) {
	contract, provider, signer := setupMathDemo(t, 1000)

	// divideBy(10) should give 100, but we claim 999
	helpers.AssertOnlyChangeRejected(t, provider, int64(999), int64(100), func(value int64) error {
		_, _, err := contract.Call("divideBy", []interface{}{int64(10)}, provider, signer, &runar.CallOptions{
			NewState: map[string]interface{}{"value": value},
		})
		return err
	})
}

func TestMathDemo_DivideBy(t *testing.T) {
	// Deploy result=100, divideBy(5) -> result=20
	contract, provider, signer := setupMathDemo(t, 100)

	txid, _, err := contract.Call("divideBy", []interface{}{int64(5)}, provider, signer, nil)
	if err != nil {
		t.Fatalf("call divideBy: %v", err)
	}
	t.Logf("divideBy TX: %s", txid)
}

func TestMathDemo_ClampValue(t *testing.T) {
	// Deploy result=500, clampValue(10, 100) -> result=100
	contract, provider, signer := setupMathDemo(t, 500)

	txid, _, err := contract.Call("clampValue", []interface{}{int64(10), int64(100)}, provider, signer, nil)
	if err != nil {
		t.Fatalf("call clampValue: %v", err)
	}
	t.Logf("clampValue TX: %s", txid)
}

func TestMathDemo_Normalize(t *testing.T) {
	// Deploy result=-42, normalize() -> result=-1
	contract, provider, signer := setupMathDemo(t, -42)

	txid, _, err := contract.Call("normalize", []interface{}{}, provider, signer, nil)
	if err != nil {
		t.Fatalf("call normalize: %v", err)
	}
	t.Logf("normalize TX: %s", txid)
}

func TestMathDemo_SquareRoot(t *testing.T) {
	// Deploy result=144, squareRoot() -> result=12
	contract, provider, signer := setupMathDemo(t, 144)

	txid, _, err := contract.Call("squareRoot", []interface{}{}, provider, signer, nil)
	if err != nil {
		t.Fatalf("call squareRoot: %v", err)
	}
	t.Logf("squareRoot TX: %s", txid)
}

func TestMathDemo_Exponentiate(t *testing.T) {
	// Deploy result=2, exponentiate(3) -> result=8
	contract, provider, signer := setupMathDemo(t, 2)

	txid, _, err := contract.Call("exponentiate", []interface{}{int64(3)}, provider, signer, nil)
	if err != nil {
		t.Fatalf("call exponentiate: %v", err)
	}
	t.Logf("exponentiate TX: %s", txid)
}

func TestMathDemo_ReduceGcd(t *testing.T) {
	// Deploy result=48, reduceGcd(18) -> result=6
	contract, provider, signer := setupMathDemo(t, 48)

	txid, _, err := contract.Call("reduceGcd", []interface{}{int64(18)}, provider, signer, nil)
	if err != nil {
		t.Fatalf("call reduceGcd: %v", err)
	}
	t.Logf("reduceGcd TX: %s", txid)
}

func TestMathDemo_ComputeLog2(t *testing.T) {
	// Deploy result=256, computeLog2() -> result=8
	contract, provider, signer := setupMathDemo(t, 256)

	txid, _, err := contract.Call("computeLog2", []interface{}{}, provider, signer, nil)
	if err != nil {
		t.Fatalf("call computeLog2: %v", err)
	}
	t.Logf("computeLog2 TX: %s", txid)
}

func TestMathDemo_ScaleByRatio(t *testing.T) {
	// Deploy result=100, scaleByRatio(3, 4) -> result=75
	contract, provider, signer := setupMathDemo(t, 100)

	txid, _, err := contract.Call("scaleByRatio", []interface{}{int64(3), int64(4)}, provider, signer, nil)
	if err != nil {
		t.Fatalf("call scaleByRatio: %v", err)
	}
	t.Logf("scaleByRatio TX: %s", txid)
}

func TestMathDemo_ChainOperations(t *testing.T) {
	// Deploy result=1000
	// divideBy(10) -> 100
	// squareRoot() -> 10
	// scaleByRatio(5, 1) -> 50
	contract, provider, signer := setupMathDemo(t, 1000)

	txid1, _, err := contract.Call("divideBy", []interface{}{int64(10)}, provider, signer, nil)
	if err != nil {
		t.Fatalf("call divideBy (1000->100): %v", err)
	}
	t.Logf("result->100 TX: %s", txid1)

	txid2, _, err := contract.Call("squareRoot", []interface{}{}, provider, signer, nil)
	if err != nil {
		t.Fatalf("call squareRoot (100->10): %v", err)
	}
	t.Logf("result->10 TX: %s", txid2)

	txid3, _, err := contract.Call("scaleByRatio", []interface{}{int64(5), int64(1)}, provider, signer, nil)
	if err != nil {
		t.Fatalf("call scaleByRatio (10->50): %v", err)
	}
	t.Logf("result->50 TX: %s", txid3)
	t.Logf("chain: 1000->100->10->50 succeeded")
}

// TestMathDemo_RemainingMethods spends the methods no other test in this file
// calls (F-0303). The expected values are worked out by hand, and are read back
// from the output script the node returns, not from the SDK's own state.
func TestMathDemo_RemainingMethods(t *testing.T) {
	for _, c := range []struct {
		method  string
		initial int64
		args    []interface{}
		want    int64
	}{
		{"withdrawWithFee", 10000, []interface{}{int64(1000), int64(250)}, 8975}, // 1000 + 1000*250/10000
		{"withdrawWithFee", 1025, []interface{}{int64(1000), int64(250)}, 0},     // exactly the whole balance
		{"makeAbs", -42, []interface{}{}, 42},
		{"makeAbs", 42, []interface{}{}, 42},
		{"takeMin", 500, []interface{}{int64(300)}, 300},
		{"takeMin", 500, []interface{}{int64(700)}, 500},
		{"takeMax", 500, []interface{}{int64(300)}, 500},
		{"takeMax", 500, []interface{}{int64(700)}, 700},
		{"moduloBy", 17, []interface{}{int64(5)}, 2},
		{"moduloBy", -17, []interface{}{int64(5)}, -2}, // OP_MOD keeps the dividend's sign
		{"divmodBy", 17, []interface{}{int64(5)}, 3},
	} {
		t.Run(fmt.Sprintf("%s_%d_%v", c.method, c.initial, c.args), func(t *testing.T) {
			contract, provider, signer := setupMathDemo(t, c.initial)
			txid, _, err := contract.Call(c.method, c.args, provider, signer, nil)
			if err != nil {
				t.Fatalf("call: %v", err)
			}
			if _, err := helpers.AssertOnChainState(contract.Artifact, txid, 0, map[string]interface{}{"value": c.want}); err != nil {
				t.Fatalf("on-chain state: %v", err)
			}
		})
	}
}

// TestMathDemo_WithdrawWithFee_Overdraw_Rejected: the fee counts against the
// balance, so 1000 plus its 25 fee cannot come out of 1024.
func TestMathDemo_WithdrawWithFee_Overdraw_Rejected(t *testing.T) {
	contract, provider, signer := setupMathDemo(t, 1024)
	expectNodeRejects(t, "withdrawal over the balance", contract, provider, signer,
		"withdrawWithFee", []interface{}{int64(1000), int64(250)}, nil)
	// 1000 plus its 2.5% fee is 1025 of 1024; 999 plus its fee is 1023.
	if _, _, err := contract.Call("withdrawWithFee", []interface{}{int64(999), int64(250)}, provider, signer, nil); err != nil {
		t.Fatalf("control: a withdrawal within the balance must be accepted: %v", err)
	}
}

// TestMathDemo_AssertWithin: the range is [lo, hi).
func TestMathDemo_AssertWithin(t *testing.T) {
	contract, provider, signer := setupMathDemo(t, 10)
	expectNodeRejects(t, "value equal to hi", contract, provider, signer, "assertWithin", []interface{}{int64(5), int64(10)}, nil)
	expectNodeRejects(t, "value below lo", contract, provider, signer, "assertWithin", []interface{}{int64(11), int64(20)}, nil)
	if _, _, err := contract.Call("assertWithin", []interface{}{int64(10), int64(11)}, provider, signer, nil); err != nil {
		t.Fatalf("value equal to lo must be accepted: %v", err)
	}
}

func TestMathDemo_AssertNonZero(t *testing.T) {
	zero, provider, signer := setupMathDemo(t, 0)
	expectNodeRejects(t, "zero value", zero, provider, signer, "assertNonZero", []interface{}{}, nil)

	negative, provider, signer := setupMathDemo(t, -1)
	if _, _, err := negative.Call("assertNonZero", []interface{}{}, provider, signer, nil); err != nil {
		t.Fatalf("a non-zero value must be accepted: %v", err)
	}
}
