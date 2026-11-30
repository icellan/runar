//go:build integration

package integration

import (
	"sync"
	"testing"

	"runar-integration/helpers"

	runar "github.com/icellan/runar/packages/runar-go"
)

var cvArtifact *runar.RunarArtifact
var cvOnce sync.Once

func getCVArtifact(t *testing.T) *runar.RunarArtifact {
	cvOnce.Do(func() {
		var err error
		cvArtifact, err = helpers.CompileToSDKArtifact(
			"examples/ts/covenant-vault/CovenantVault.runar.ts",
			map[string]interface{}{},
		)
		if err != nil {
			t.Fatalf("compile CovenantVault: %v", err)
		}
	})
	return cvArtifact
}

func deployCovenantVault(t *testing.T, owner, recipient *helpers.Wallet, minAmount int64) *runar.RunarContract {
	t.Helper()

	artifact := getCVArtifact(t)
	t.Logf("CovenantVault script: %d bytes", len(artifact.Script)/2)

	contract := runar.NewRunarContract(artifact, []interface{}{
		owner.PubKeyHex(),
		recipient.PubKeyHashHex(),
		int64(minAmount),
	})

	funder := helpers.NewWallet()
	helpers.RPCCall("importaddress", funder.Address, "", false)
	_, err := helpers.FundWallet(funder, 1.0)
	if err != nil {
		t.Fatalf("fund: %v", err)
	}

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer, err := helpers.SDKSignerFromWallet(funder)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	_, _, err = contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: 5000})
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}

	return contract
}

func TestCovenantVault_Compile(t *testing.T) {
	artifact := getCVArtifact(t)
	if artifact.ContractName != "CovenantVault" {
		t.Fatalf("expected contract name CovenantVault, got %s", artifact.ContractName)
	}
	t.Logf("CovenantVault compiled: %d bytes", len(artifact.Script)/2)
}

func TestCovenantVault_Deploy(t *testing.T) {
	owner := helpers.NewWallet()
	recipient := helpers.NewWallet()
	contract := deployCovenantVault(t, owner, recipient, 1000)
	utxo := contract.GetCurrentUtxo()
	if utxo == nil {
		t.Fatalf("no UTXO after deploy")
	}
	t.Logf("deployed with minAmount=1000")
}

func TestCovenantVault_DeployZeroMinAmount(t *testing.T) {
	owner := helpers.NewWallet()
	recipient := helpers.NewWallet()
	contract := deployCovenantVault(t, owner, recipient, 0)
	utxo := contract.GetCurrentUtxo()
	if utxo == nil {
		t.Fatalf("no UTXO after deploy")
	}
	t.Logf("deployed with minAmount=0")
}

func TestCovenantVault_DeployLargeMinAmount(t *testing.T) {
	owner := helpers.NewWallet()
	recipient := helpers.NewWallet()
	contract := deployCovenantVault(t, owner, recipient, 100000000)
	utxo := contract.GetCurrentUtxo()
	if utxo == nil {
		t.Fatalf("no UTXO after deploy")
	}
	t.Logf("deployed with minAmount=100000000 (1 BTC)")
}

func TestCovenantVault_DeploySameKey(t *testing.T) {
	wallet := helpers.NewWallet()
	contract := deployCovenantVault(t, wallet, wallet, 1000)
	utxo := contract.GetCurrentUtxo()
	if utxo == nil {
		t.Fatalf("no UTXO after deploy")
	}
	t.Logf("deployed with same key as owner and recipient")
}

func TestCovenantVault_ValidSpend(t *testing.T) {
	owner := helpers.NewWallet()
	recipient := helpers.NewWallet()
	minAmount := int64(1000)

	contract := deployCovenantVault(t, owner, recipient, minAmount)

	// spend(sig, txPreimage) via SDK terminal call — the covenant verifies
	// the output hash matches a P2PKH to the registered recipient.
	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer, err := helpers.SDKSignerFromWallet(owner)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	callOpts := &runar.CallOptions{
		TerminalOutputs: []runar.TerminalOutput{
			{ScriptHex: recipient.P2PKHScript(), Satoshis: minAmount},
		},
	}
	txid, _, err := contract.Call(
		"spend",
		[]interface{}{nil, nil}, // sig + txPreimage — auto-computed by SDK
		provider, signer, callOpts,
	)
	if err != nil {
		t.Fatalf("spend failed: %v", err)
	}
	t.Logf("spend TX: %s", txid)
}

// TestCovenantVault_WrongOutput_Rejected verifies the covenant rejects a transaction
// whose output doesn't match the expected P2PKH to the registered recipient.
func TestCovenantVault_WrongOutput_Rejected(t *testing.T) {
	owner := helpers.NewWallet()
	recipient := helpers.NewWallet()
	minAmount := int64(1000)

	contract := deployCovenantVault(t, owner, recipient, minAmount)

	// spend(sig, txPreimage) through the SDK, exactly as
	// TestCovenantVault_ValidSpend does it, signed by the OWNER in both arms.
	// The one variable is the output script (F-0013):
	//
	//   1. paying the OWNER instead of the registered recipient — the node
	//      must refuse it with a script failure;
	//   2. paying the RECIPIENT, from the same UTXO — the node must accept it.
	//
	// The owner's signature and the preimage are valid for their own
	// transaction in both arms, so arm 1 can only fail on
	// hash256(expectedOutput) === extractOutputHash(txPreimage). This negative
	// used to hand-build a pre-BUG-100 unlock (extra OP_PUSH_TX signature
	// push, untrimmed preimage) that was refused for the correct output too.
	//
	// Not proven: the node's reason text is the generic script-verify failure,
	// so the guard is isolated by the differential, not by the message. A
	// wrong AMOUNT to the right recipient is not exercised.
	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer, err := helpers.SDKSignerFromWallet(owner)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	spendTo := func(scriptHex string) error {
		_, _, callErr := contract.Call(
			"spend",
			[]interface{}{nil, nil}, // sig + txPreimage — auto-computed by SDK
			provider, signer,
			&runar.CallOptions{TerminalOutputs: []runar.TerminalOutput{
				{ScriptHex: scriptHex, Satoshis: minAmount},
			}},
		)
		return callErr
	}

	before := provider.BroadcastAttempts
	if bad := helpers.CheckNodeRejected(provider, before, spendTo(owner.P2PKHScript()), helpers.ScriptVerifyFailed); bad != nil {
		t.Fatalf("SECURITY: a spend paying the owner instead of the recipient was not rejected by the node: %v", bad)
	}
	if err := spendTo(recipient.P2PKHScript()); err != nil {
		t.Fatalf("positive control: the same spend paying the recipient must be accepted, got: %v", err)
	}
}
