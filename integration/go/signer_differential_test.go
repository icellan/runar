//go:build integration

package integration

import (
	"testing"

	"runar-integration/helpers"

	runar "github.com/icellan/runar/packages/runar-go"
)

// assertOnlyOwnerSigSpends is the wrong-signer negative and its positive
// control in one (F-0013). It prepares ONE spend of the contract's current
// UTXO through the SDK (the current, post-BUG-100 witness layout: no
// OP_PUSH_TX signature push, sighash over the script trimmed at the method's
// OP_CODESEPARATOR), then finalizes that same PreparedCall twice:
//
//  1. with the Sig argument signed by `attacker` — the node must refuse it
//     with a script failure;
//  2. with the Sig argument signed by `owner` — the node must accept it.
//
// Both transactions spend the same UTXO with the same inputs, outputs,
// preimage and unlock layout; the Sig push is the only thing that differs.
// So the rejection in (1) is caused by the signature, i.e. by the method's
// checkSig — not by a malformed witness, which is what these negatives used to
// die on: their hand-built pre-BUG-100 unlock was refused for the owner's key
// too.
//
// Not proven: the node's reason text is the generic script-verify failure, so
// the guard is isolated by the single-variable differential, not by the
// message. And a signature from the right key over the WRONG sighash is not
// exercised here.
func assertOnlyOwnerSigSpends(t *testing.T, contract *runar.RunarContract, provider *helpers.BatchRPCProvider, method string, args []interface{}, opts *runar.CallOptions, owner, attacker *helpers.Wallet) {
	t.Helper()

	ownerSigner, err := helpers.SDKSignerFromWallet(owner)
	if err != nil {
		t.Fatalf("owner signer: %v", err)
	}
	attackerSigner, err := helpers.SDKSignerFromWallet(attacker)
	if err != nil {
		t.Fatalf("attacker signer: %v", err)
	}

	utxo := contract.GetCurrentUtxo()
	if utxo == nil {
		t.Fatalf("contract has no current UTXO")
	}
	prepared, err := contract.PrepareCall(method, args, provider, ownerSigner, opts)
	if err != nil {
		t.Fatalf("PrepareCall %s: %v", method, err)
	}
	if len(prepared.SigIndices) != 1 {
		t.Fatalf("%s: expected exactly one Sig argument, got %v", method, prepared.SigIndices)
	}

	// The user checkSig of a stateful method runs after the auto-injected
	// OP_CODESEPARATOR, so its scriptCode is the script after that separator.
	codesep := recoverCodeSep(t, prepared.TxHex, utxo.Script, utxo.Satoshis, prepared.Preimage, methodSigHashType(contract.Artifact, method))
	subscript := utxo.Script
	if codesep >= 0 {
		subscript = subscript[(codesep+1)*2:]
	}
	finalizeAs := func(s runar.Signer) error {
		sig, signErr := s.Sign(prepared.TxHex, 0, subscript, utxo.Satoshis, nil)
		if signErr != nil {
			t.Fatalf("sign: %v", signErr)
		}
		_, _, callErr := contract.FinalizeCall(prepared, map[int]string{prepared.SigIndices[0]: sig}, provider)
		return callErr
	}

	before := provider.BroadcastAttempts
	if bad := helpers.CheckNodeRejected(provider, before, finalizeAs(attackerSigner), helpers.ScriptVerifyFailed); bad != nil {
		t.Fatalf("SECURITY: %s signed by a non-owner key was not rejected by the node: %v", method, bad)
	}
	if err := finalizeAs(ownerSigner); err != nil {
		t.Fatalf("positive control: the same spend signed by the owner must be accepted, got: %v", err)
	}
}
