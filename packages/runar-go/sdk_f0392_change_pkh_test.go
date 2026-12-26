package runar

import (
	"encoding/json"
	"os"
	"testing"
)

// F-0392: CallOptions.ChangeAddress given as a 40-hex pubkey hash.
//
// Proves: Go builds the transactions of the shared vector
// conformance/sdk-call/change-pkh.json, which the TS SDK stamped and
// @bsv/sdk Spend accepts, through PrepareCall and through Call.
// Does NOT prove: acceptance by a node. Go had no defect here; this is the
// second implementation the vector is checked against.
func TestF0392_ChangePkhMatchesSharedVector(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/sdk-call/change-pkh.json")
	if err != nil {
		t.Fatal(err)
	}
	type callCase struct {
		Artifact                               RunarArtifact
		Method, ChangePubKey                   string
		ContractUtxo                           UTXO
		PreparedTxHex, Sighash, BroadcastTxHex string
	}
	var v struct {
		PrivKeyHex, PubKeyHex, ChangePkh string
		FundingUtxo                      UTXO
		Stateful, Stateless              callCase
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		c    callCase
		args []interface{}
	}{
		{v.Stateful, []interface{}{nil}},
		{v.Stateless, []interface{}{nil, v.PubKeyHex}},
	} {
		if len(v.ChangePkh) != 40 || tc.c.BroadcastTxHex == "" {
			t.Fatal("the vector is incomplete")
		}
		signer, err := NewLocalSigner(v.PrivKeyHex)
		if err != nil {
			t.Fatal(err)
		}
		address, err := signer.GetAddress()
		if err != nil {
			t.Fatal(err)
		}
		provider := NewMockProvider("testnet")
		provider.AddContractUtxo("contract", &tc.c.ContractUtxo)
		provider.AddUtxo(address, v.FundingUtxo)
		options := &CallOptions{ChangeAddress: v.ChangePkh, ChangePubKey: tc.c.ChangePubKey}

		c, err := FromUtxo(&tc.c.Artifact, tc.c.ContractUtxo)
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := c.PrepareCall(tc.c.Method, tc.args, provider, signer, options)
		if err != nil {
			t.Fatalf("%s: prepare: %v", tc.c.Method, err)
		}
		if prepared.TxHex != tc.c.PreparedTxHex || prepared.Sighash != tc.c.Sighash {
			t.Errorf("%s: prepared tx or sighash differs from the vector", tc.c.Method)
		}

		if c, err = FromUtxo(&tc.c.Artifact, tc.c.ContractUtxo); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.Call(tc.c.Method, tc.args, provider, signer, options); err != nil {
			t.Fatalf("%s: call: %v", tc.c.Method, err)
		}
		if sent := provider.GetBroadcastedTxs(); len(sent) != 1 || sent[0] != tc.c.BroadcastTxHex {
			t.Errorf("%s: broadcast tx differs from the vector", tc.c.Method)
		}
	}
}
